// fastscan: walks folders and reports risky program files as JSON lines.
// Build: g++ -O2 -std=c++17 fastscan.cpp -o fastscan      (Windows: add -static and name it fastscan.exe)
// Usage: fastscan [--max N] [--maxsize MB] ROOT...
// A line per flagged file: {"path","size","mtime","sha256","entropy","reason"}; last line: {"summary":{...}}
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

namespace {

const std::set<std::string> kExecExt = {".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1",
                                        ".vbs", ".js", ".jse", ".wsf", ".msi", ".jar"};
const std::set<std::string> kDisguiseExt = {".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".com"};
const std::set<std::string> kDisguiseAs = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
                                           ".jpg", ".jpeg", ".png", ".txt", ".zip", ".rar"};
const char *kRisky[] = {"/appdata/local/temp/", "/windows/temp/", "/temp/", "/downloads/", "/users/public/",
                        "/$recycle.bin/", "/tmp/", "/dev/shm/", "/var/tmp/"};
const char *kTrusted[] = {"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"};
const char *kWinTrusted[] = {"/windows/", "/program files/", "/program files (x86)/"};
const char *kSkip[] = {"/proc", "/sys", "/dev", "/run"};
const double kHighEntropy = 7.4;

std::string lower(std::string s) {
    for (auto &c : s) c = (c >= 'A' && c <= 'Z') ? c + 32 : c;
    return s;
}

bool starts_at(const std::string &s, size_t off, const char *p) { return s.compare(off, std::strlen(p), p) == 0; }

bool is_risky(const std::string &lp) {
    for (auto r : kRisky)
        if (lp.find(r) != std::string::npos) return true;
    return false;
}

bool is_trusted(const std::string &lp) {
    if (lp.size() > 1 && lp[1] == ':') {
        for (auto t : kWinTrusted)
            if (starts_at(lp, 2, t)) return true;
        return false;
    }
    for (auto t : kTrusted)
        if (starts_at(lp, 0, t)) return true;
    return false;
}

// ---- SHA-256 ----
class Sha256 {
public:
    Sha256() {
        static const u32 init[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
        std::memcpy(h_, init, sizeof h_);
    }
    void update(const u8 *d, size_t n) {
        total_ += n;
        while (n) {
            size_t take = std::min<size_t>(n, 64 - used_);
            std::memcpy(buf_ + used_, d, take);
            used_ += take; d += take; n -= take;
            if (used_ == 64) { block(buf_); used_ = 0; }
        }
    }
    std::string hex() {
        u64 bits = total_ * 8;
        u8 b = 0x80;
        update(&b, 1);
        b = 0;
        while (used_ != 56) update(&b, 1);
        u8 len[8];
        for (int i = 0; i < 8; i++) len[i] = static_cast<u8>(bits >> (56 - 8 * i));
        update(len, 8);
        char out[65];
        for (int i = 0; i < 8; i++) std::snprintf(out + 8 * i, 9, "%08x", h_[i]);
        return out;
    }

private:
    static u32 rotr(u32 x, int n) { return (x >> n) | (x << (32 - n)); }
    void block(const u8 *p) {
        static const u32 K[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        u32 w[64];
        for (int i = 0; i < 16; i++)
            w[i] = (u32)p[4 * i] << 24 | (u32)p[4 * i + 1] << 16 | (u32)p[4 * i + 2] << 8 | (u32)p[4 * i + 3];
        for (int i = 16; i < 64; i++) {
            u32 s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            u32 s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        u32 v[8];
        std::memcpy(v, h_, sizeof v);
        for (int i = 0; i < 64; i++) {
            u32 t1 = v[7] + (rotr(v[4], 6) ^ rotr(v[4], 11) ^ rotr(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K[i] + w[i];
            u32 t2 = (rotr(v[0], 2) ^ rotr(v[0], 13) ^ rotr(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
            std::memmove(v + 1, v, 7 * sizeof(u32));  // shift a..g down to b..h
            v[4] += t1;                               // e = d + t1 (d is now at v[4])
            v[0] = t1 + t2;                           // a = t1 + t2
        }
        for (int i = 0; i < 8; i++) h_[i] += v[i];
    }
    u32 h_[8];
    u8 buf_[64];
    size_t used_ = 0;
    u64 total_ = 0;
};

double entropy(const std::vector<u8> &d) {
    if (d.empty()) return 0;
    size_t c[256] = {0};
    for (u8 b : d) c[b]++;
    double h = 0;
    for (size_t n : c)
        if (n) { double p = double(n) / d.size(); h -= p * std::log2(p); }
    return h;
}

std::string jstr(const std::string &s) {
    std::string o = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += c; }
        else if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += c;
    }
    return o + "\"";
}

std::string sha256_file(const fs::path &p) {
    std::ifstream f(p, std::ios::binary);
    Sha256 h;
    std::vector<u8> buf(1 << 20);
    while (f) {
        f.read(reinterpret_cast<char *>(buf.data()), buf.size());
        h.update(buf.data(), static_cast<size_t>(f.gcount()));
    }
    return h.hex();
}

}  // namespace

int main(int argc, char **argv) {
    size_t max_rows = 2000;
    u64 max_hash = 64ull << 20;
    std::vector<std::string> roots;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--max" && i + 1 < argc) max_rows = std::stoul(argv[++i]);
        else if (a == "--maxsize" && i + 1 < argc) max_hash = std::stoull(argv[++i]) << 20;
        else roots.push_back(a);
    }
    auto t0 = std::chrono::steady_clock::now();
    size_t files = 0, rows = 0;

    for (const auto &root : roots) {
        std::error_code ec;
        fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec), end;
        while (!ec && it != end) {
            try {
                const fs::directory_entry &e = *it;
                std::error_code e1;
                std::string lp = lower(e.path().generic_u8string());
                if (e.is_symlink(e1)) {
                    // never follow links
                } else if (e.is_directory(e1)) {
                    bool skip = lp.size() >= 6 && lp.compare(lp.size() - 6, 6, "/winsxs") == 0;
                    for (auto s : kSkip) skip = skip || lp == s;
                    if (skip) it.disable_recursion_pending();
                } else if (e.is_regular_file(e1)) {
                    fs::path p = e.path();
                    std::string ext = lower(p.extension().generic_u8string());
                    bool exec = kExecExt.count(ext) > 0;
#ifndef _WIN32
                    if (!exec) exec = (e.status(e1).permissions() & fs::perms::owner_exec) != fs::perms::none;
#endif
                    if (exec) {
                        ++files;
                        bool dbl = kDisguiseExt.count(ext) && kDisguiseAs.count(lower(p.stem().extension().generic_u8string()));
                        bool risky = is_risky(lp);
                        if (dbl || risky || !is_trusted(lp)) {
                            u64 size = e.file_size(e1);
                            std::vector<u8> head(1 << 20);
                            std::ifstream f(p, std::ios::binary);
                            f.read(reinterpret_cast<char *>(head.data()), head.size());
                            head.resize(static_cast<size_t>(f.gcount()));
                            double ent = entropy(head);
                            const char *reason = dbl ? "double_extension" : risky ? "risky_folder"
                                                 : (ent >= kHighEntropy && size >= 20000) ? "high_entropy" : nullptr;
                            if (reason && rows < max_rows) {
                                auto ft = fs::last_write_time(p, e1);
                                auto sys = std::chrono::time_point_cast<std::chrono::seconds>(
                                    ft - fs::file_time_type::clock::now() + std::chrono::system_clock::now());
                                std::string sha = size <= max_hash ? sha256_file(p) : "";
                                std::printf("{\"path\":%s,\"size\":%llu,\"mtime\":%lld,\"sha256\":\"%s\",\"entropy\":%.3f,\"reason\":\"%s\"}\n",
                                            jstr(p.generic_u8string()).c_str(), (unsigned long long)size,
                                            (long long)sys.time_since_epoch().count(), sha.c_str(), ent, reason);
                                ++rows;
                            }
                        }
                    }
                }
            } catch (const std::exception &) {
                // unreadable name or file: skip it
            }
            it.increment(ec);
        }
    }
    double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    std::printf("{\"summary\":{\"files\":%zu,\"emitted\":%zu,\"seconds\":%.1f}}\n", files, rows, secs);
    return 0;
}
