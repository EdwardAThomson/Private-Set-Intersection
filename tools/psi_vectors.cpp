// Cross-language test-vector emitter for the deterministic tag-mode exchange.
//
// Runs ONE direction of the exchange (Bob tags, Alice blinds, Bob transforms,
// Alice finalises) through the element-list entry points with
// DeterministicRng(seed, level 0, dir), and prints every wire body plus the
// intermediate values a port needs for debugging, as one JSON object on
// stdout. Ports (for example a TypeScript client) pin this output as a
// fixture and must reproduce it byte for byte.
//
// Usage: psi_vectors <input-file>      ("-" reads stdin)
//
// Input format, one item per line ('#' lines and blank lines are ignored
// everywhere, so an empty element cannot be expressed):
//
//   seed: <64 hex>          sets both seeds (or give the two below)
//   bob_seed: <64 hex>      Bob-role party's turn seed
//   alice_seed: <64 hex>    Alice-role party's turn seed
//   dir: <0 or 1>
//   digest_over: <bytes>    optional: a body longer than this is emitted as
//                           length and SHA-256 only, and an element list
//                           whose elements total more bytes than this as
//                           count and listDigest only (default: always full)
//   bob:                    then one element per line, HEX of its bytes
//   alice:                  then one element per line, HEX of its bytes
//
// Elements are hex-encoded in the input because real element strings may
// contain newlines. They are handed to the protocol exactly in the given
// order (no sorting, no padding): ordering and padding of the elements are
// the caller's layer, and the vector pins what the protocol does with a given
// list. One thing the protocol does itself: the tags go out sorted by their
// own bytes, whatever the order of the elements (docs/commit_reveal_spec.md,
// section 5).
//
// listDigest = SHA-256 over LE32(len(e)) || e for each element e in order.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "crypto_utils.h"
#include "derivation.h"
#include "psi_protocol.h"
#include "random_utils.h"

extern "C" {
#include <sodium.h>
}

namespace {

std::string toHex(const unsigned char* data, std::size_t size) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (std::size_t i = 0; i < size; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0F]);
    }
    return out;
}

template <std::size_t N>
std::string toHex(const std::array<unsigned char, N>& data) {
    return toHex(data.data(), data.size());
}

std::vector<unsigned char> fromHex(const std::string& hex) {
    if (hex.size() % 2 != 0) {
        throw std::runtime_error("odd-length hex: " + hex);
    }
    std::vector<unsigned char> out(hex.size() / 2);
    std::size_t written = 0;
    if (sodium_hex2bin(out.data(), out.size(), hex.c_str(), hex.size(), nullptr, &written,
                       nullptr) != 0 ||
        written != out.size()) {
        throw std::runtime_error("invalid hex: " + hex);
    }
    return out;
}

std::array<unsigned char, 32> fromHex32(const std::string& hex) {
    const auto bytes = fromHex(hex);
    if (bytes.size() != 32) {
        throw std::runtime_error("expected 32 bytes of hex, got " + std::to_string(bytes.size()));
    }
    std::array<unsigned char, 32> out{};
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return out;
}

std::string trim(const std::string& s) {
    const auto begin = s.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos) {
        return "";
    }
    const auto end = s.find_last_not_of(" \t\r\n");
    return s.substr(begin, end - begin + 1);
}

// JSON string literal. Elements and bodies are ASCII; anything outside
// printable ASCII is escaped as \u00XX so the output is plain ASCII.
std::string jsonString(const std::string& s) {
    std::string out = "\"";
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20 || c >= 0x7F) {
                    static const char* digits = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(digits[c >> 4]);
                    out.push_back(digits[c & 0x0F]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out += "\"";
    return out;
}

std::string sha256Hex(const std::string& data) {
    unsigned char digest[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(digest, reinterpret_cast<const unsigned char*>(data.data()), data.size());
    return toHex(digest, sizeof digest);
}

std::string bodyJson(const std::string& body, std::size_t digestOver) {
    std::ostringstream out;
    out << "{\"length\":" << body.size() << ",\"sha256\":\"" << sha256Hex(body) << "\"";
    if (body.size() <= digestOver) {
        out << ",\"body\":" << jsonString(body);
    }
    out << "}";
    return out.str();
}

std::string listDigestHex(const std::vector<std::string>& items) {
    std::string material;
    for (const auto& item : items) {
        const auto len = static_cast<std::uint32_t>(item.size());
        for (int i = 0; i < 4; ++i) {
            material.push_back(static_cast<char>((len >> (8 * i)) & 0xFF));
        }
        material += item;
    }
    return sha256Hex(material);
}

std::string stringArrayJson(const std::vector<std::string>& items) {
    std::string out = "[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i != 0) {
            out += ",";
        }
        out += jsonString(items[i]);
    }
    out += "]";
    return out;
}

std::string elementListJson(const std::vector<std::string>& items, std::size_t digestOver) {
    std::size_t total = 0;
    for (const auto& item : items) {
        total += item.size();
    }
    if (total <= digestOver) {
        return stringArrayJson(items);
    }
    return "{\"count\":" + std::to_string(items.size()) + ",\"listDigest\":\"" +
           listDigestHex(items) + "\"}";
}

struct Input {
    std::array<unsigned char, 32> bobSeed{};
    std::array<unsigned char, 32> aliceSeed{};
    bool haveBobSeed{false};
    bool haveAliceSeed{false};
    int dir{-1};
    std::size_t digestOver{static_cast<std::size_t>(-1)};
    std::vector<std::string> bob;
    std::vector<std::string> alice;
};

Input parseInput(std::istream& in) {
    Input input;
    enum class Section { Header, Bob, Alice } section = Section::Header;
    std::string line;
    while (std::getline(in, line)) {
        const std::string trimmed = trim(line);
        if (trimmed.empty() || trimmed[0] == '#') {
            continue;
        }
        if (trimmed == "bob:") {
            section = Section::Bob;
            continue;
        }
        if (trimmed == "alice:") {
            section = Section::Alice;
            continue;
        }
        if (section == Section::Bob || section == Section::Alice) {
            const auto bytes = fromHex(trimmed);
            std::string element(bytes.begin(), bytes.end());
            (section == Section::Bob ? input.bob : input.alice).push_back(std::move(element));
            continue;
        }
        const auto colon = trimmed.find(':');
        if (colon == std::string::npos) {
            throw std::runtime_error("malformed input line: " + trimmed);
        }
        const std::string key = trim(trimmed.substr(0, colon));
        const std::string value = trim(trimmed.substr(colon + 1));
        if (key == "seed") {
            input.bobSeed = input.aliceSeed = fromHex32(value);
            input.haveBobSeed = input.haveAliceSeed = true;
        } else if (key == "bob_seed") {
            input.bobSeed = fromHex32(value);
            input.haveBobSeed = true;
        } else if (key == "alice_seed") {
            input.aliceSeed = fromHex32(value);
            input.haveAliceSeed = true;
        } else if (key == "dir") {
            input.dir = std::stoi(value);
        } else if (key == "digest_over") {
            input.digestOver = std::stoull(value);
        } else {
            throw std::runtime_error("unknown input field: " + key);
        }
    }
    if (!input.haveBobSeed || !input.haveAliceSeed) {
        throw std::runtime_error("input needs seed, or both bob_seed and alice_seed");
    }
    if (input.dir != 0 && input.dir != 1) {
        throw std::runtime_error("dir must be 0 or 1");
    }
    return input;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: psi_vectors <input-file | ->\n";
        return 1;
    }
    try {
        if (sodium_init() < 0) {
            throw std::runtime_error("libsodium initialization failed");
        }

        Input input;
        const std::string path = argv[1];
        if (path == "-") {
            input = parseInput(std::cin);
        } else {
            std::ifstream file(path);
            if (!file) {
                throw std::runtime_error("cannot open " + path);
            }
            input = parseInput(file);
        }

        const std::uint32_t level = 0;
        const auto dir = static_cast<std::uint8_t>(input.dir);

        // The exchange itself, exactly as session.cpp runs one direction.
        DeterministicRng bobRng(input.bobSeed, level, dir);
        DeterministicRng aliceRng(input.aliceSeed, level, dir);
        const auto bobMessage =
            bobCreateInitialTagMessageFromElements(input.bob, nullptr, &bobRng);
        const auto aliceMessage = aliceProcessBobTagMessageFromElements(
            bobMessage.serialized, input.alice, nullptr, &aliceRng);
        const auto bobResponse = bobProcessAliceMessage(aliceMessage.serialized, bobMessage.state);
        const auto matches = aliceFinalizeIntersectionTags(bobResponse.serialized,
                                                           aliceMessage.state);

        // Blind-before-tags check: run Alice's step again against an empty
        // tag message. The fog protocol sends the blinded points before any
        // tags arrive, which is only sound if these bytes are identical.
        DeterministicRng aliceRngAgain(input.aliceSeed, level, dir);
        const auto aliceWithoutTags = aliceProcessBobTagMessageFromElements(
            "T 0\n", input.alice, nullptr, &aliceRngAgain);
        const bool blindedIndependentOfTags =
            aliceWithoutTags.serialized == aliceMessage.serialized;

        // Intermediate values for debugging a port.
        const auto bobSub0 = subseed(input.bobSeed, level, dir, 0);
        const auto bobSub1 = subseed(input.bobSeed, level, dir, 1);
        const auto aliceSub0 = subseed(input.aliceSeed, level, dir, 0);
        const auto aliceSub1 = subseed(input.aliceSeed, level, dir, 1);
        const auto chain = deriveRandomValues(3, aliceSub1);

        std::ostringstream out;
        out << "{\n";
        out << "\"tool\":\"psi_vectors\",\n";
        out << "\"format\":\"PSI_Cpp line-based v1\",\n";
        out << "\"level\":0,\n";
        out << "\"dir\":" << input.dir << ",\n";
        out << "\"bobSeed\":\"" << toHex(input.bobSeed) << "\",\n";
        out << "\"aliceSeed\":\"" << toHex(input.aliceSeed) << "\",\n";
        out << "\"bobElements\":" << elementListJson(input.bob, input.digestOver) << ",\n";
        out << "\"aliceElements\":" << elementListJson(input.alice, input.digestOver) << ",\n";

        out << "\"intermediate\":{\n";
        out << "  \"bobSubseedRole0\":\"" << toHex(bobSub0) << "\",\n";
        out << "  \"bobSubseedRole1\":\"" << toHex(bobSub1) << "\",\n";
        out << "  \"aliceSubseedRole0\":\"" << toHex(aliceSub0) << "\",\n";
        out << "  \"aliceSubseedRole1\":\"" << toHex(aliceSub1) << "\",\n";
        out << "  \"bobScalar\":\"" << toHex(bobMessage.state.privateScalar) << "\",\n";
        out << "  \"aliceChain\":[";
        for (std::size_t i = 0; i < chain.size(); ++i) {
            out << (i ? "," : "") << "\"" << toHex(chain[i]) << "\"";
        }
        out << "],\n";
        out << "  \"aliceBlindingScalars\":[";
        const std::size_t nScalars = std::min<std::size_t>(3, aliceMessage.state.randomScalars.size());
        for (std::size_t i = 0; i < nScalars; ++i) {
            out << (i ? "," : "") << "\"" << toHex(aliceMessage.state.randomScalars[i]) << "\"";
        }
        out << "],\n";
        // hashToGroup, H2 and the membership tag for the first element of
        // each side (Bob's under Bob's scalar).
        out << "  \"hashToGroup\":[";
        bool first = true;
        for (const auto* list : {&input.bob, &input.alice}) {
            if (list->empty()) {
                continue;
            }
            const auto& element = list->front();
            out << (first ? "" : ",") << "{\"element\":" << jsonString(element)
                << ",\"point\":\"" << toHex(hashToGroup(element)) << "\"}";
            first = false;
        }
        out << "]";
        if (!input.bob.empty()) {
            const auto point = hashToGroup(input.bob.front());
            RistrettoPoint shared{};
            if (crypto_scalarmult_ristretto255(shared.data(),
                                               bobMessage.state.privateScalar.data(),
                                               point.data()) != 0) {
                throw std::runtime_error("scalar multiplication failed");
            }
            const auto key = hashPointToKey(shared);
            out << ",\n  \"bobFirst\":{\"sharedPoint\":\"" << toHex(shared) << "\",\"h2Key\":\""
                << toHex(key) << "\",\"tag\":\"" << toHex(keyToMembershipTag(key)) << "\"}";
        }
        out << "\n},\n";

        out << "\"bobTagMessage\":" << bodyJson(bobMessage.serialized, input.digestOver) << ",\n";
        out << "\"aliceBlindedMessage\":" << bodyJson(aliceMessage.serialized, input.digestOver)
            << ",\n";
        out << "\"bobTransformedMessage\":" << bodyJson(bobResponse.serialized, input.digestOver)
            << ",\n";
        out << "\"blindedIndependentOfTags\":" << (blindedIndependentOfTags ? "true" : "false")
            << ",\n";

        // Intersection in the order aliceFinalizeIntersectionTags yields it
        // (ascending Alice index, first occurrence of each tag).
        out << "\"intersection\":[";
        for (std::size_t m = 0; m < matches.size(); ++m) {
            std::size_t index = 0;
            while (index < input.alice.size() && input.alice[index] != matches[m].element) {
                ++index;
            }
            out << (m ? "," : "") << "{\"index\":" << index
                << ",\"element\":" << jsonString(matches[m].element) << "}";
        }
        out << "]\n}\n";

        std::cout << out.str();
        return blindedIndependentOfTags ? 0 : 4;
    } catch (const std::exception& error) {
        std::cerr << "psi_vectors: " << error.what() << "\n";
        return 1;
    }
}
