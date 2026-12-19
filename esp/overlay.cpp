// overlay.cpp -- layered transparent window ESP (external process, zero injection).
//
// Data flow:
//     python tools\esp_probe.py  --writes-->  C:\ProgramData\sc_feed.bin
//                                                   |
//                                          this program only reads it
//                                                   v
//     WS_EX_LAYERED | TRANSPARENT | TOPMOST window, redrawn at 60fps
//
// Why not WM_PAINT: a layered window is driven by UpdateLayeredWindow, so the whole
// client area comes from the 32bpp bitmap we submit -- no paint messages, no flicker,
// and none of the "WM_PAINT never fires" problems from the old inject-kit overlay.
//
// Pixel format: BGRA, premultiplied alpha (required by AC_SRC_ALPHA). All blending
// is done in software so the alpha channel stays valid.
//
// Build : esp\build.cmd   (VS2022 BuildTools, cl /O2)
// Run   : start esp_probe.py first, then overlay.exe
// Keys  : F1 toggle, F2 re-attach to game window, F3 quit
//
// NOTE: this file is intentionally ASCII-only. cmd.exe / MSVC codepage handling of
//       UTF-8 comments is fragile; Chinese docs live in ..\docs\.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <vector>

// ------------------------------------------------------------------ feed layout
// v1 (48B/ent): x,y,z,hp,hpMax,dist,team,flags,name[16]
// v2 (148B/ent): 以上 + boneMask + bones[8][3]（head,chest,pelvis,lhand,rhand,lfoot,rfoot,root）
#pragma pack(push, 1)
struct FeedHeader {
    char     magic[4];      // "EF01"
    uint32_t version;
    uint32_t count;
    uint32_t screenW;
    uint32_t screenH;
    float    matrix[16];
};
struct FeedEntityV1 {
    float    x, y, z;       // world position (feet)
    float    hp, hpMax;
    float    dist;          // game units
    int32_t  team;
    uint32_t flags;         // bit0 = enemy
    char     name[16];
};
struct FeedEntityV2 {
    float    x, y, z;
    float    hp, hpMax;
    float    dist;
    int32_t  team;
    uint32_t flags;
    uint32_t boneMask;      // bit0 = bones valid
    char     name[16];
    float    bones[8][3];
};
#pragma pack(pop)

#define BONE_SLOTS 8

// unified in-memory record
struct Entity {
    float    x = 0, y = 0, z = 0;
    float    hp = 0, hpMax = 0, dist = 0;
    int32_t  team = 0;
    uint32_t flags = 0;
    uint32_t boneMask = 0;
    char     name[16] = {0};
    float    bones[BONE_SLOTS][3] = {};
};

// ------------------------------------------------------------------ canvas
struct Canvas {
    int w = 0, h = 0;
    std::vector<uint32_t> px;   // premultiplied BGRA

    void resize(int nw, int nh) {
        if (nw == w && nh == h) return;
        w = nw; h = nh;
        px.assign((size_t)w * h, 0);
    }
    void clear() { if (!px.empty()) std::memset(px.data(), 0, px.size() * 4); }

    inline void blend(int x, int y, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
        if (x < 0 || y < 0 || x >= w || y >= h || a == 0) return;
        uint32_t& d = px[(size_t)y * w + x];
        uint32_t sa = a;
        uint32_t dr = (d >> 16) & 0xFF, dg = (d >> 8) & 0xFF, db = d & 0xFF, da = (d >> 24) & 0xFF;
        uint32_t inv = 255 - sa;
        uint32_t nr = ((uint32_t)r * sa) / 255 + dr * inv / 255;
        uint32_t ng = ((uint32_t)g * sa) / 255 + dg * inv / 255;
        uint32_t nb = ((uint32_t)b * sa) / 255 + db * inv / 255;
        uint32_t na = sa + da * inv / 255;
        d = (na << 24) | (nr << 16) | (ng << 8) | nb;
    }

    void fillRect(int x0, int y0, int x1, int y1, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
        if (x1 < x0) { int t = x0; x0 = x1; x1 = t; }
        if (y1 < y0) { int t = y0; y0 = y1; y1 = t; }
        for (int y = y0; y <= y1; ++y)
            for (int x = x0; x <= x1; ++x)
                blend(x, y, r, g, b, a);
    }
    void rect(int x0, int y0, int x1, int y1, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
        fillRect(x0, y0, x1, y0, r, g, b, a);
        fillRect(x0, y1, x1, y1, r, g, b, a);
        fillRect(x0, y0, x0, y1, r, g, b, a);
        fillRect(x1, y0, x1, y1, r, g, b, a);
    }
    void line(int x0, int y0, int x1, int y1, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
        int dx = abs(x1 - x0), sx = x0 < x1 ? 1 : -1;
        int dy = -abs(y1 - y0), sy = y0 < y1 ? 1 : -1;
        int err = dx + dy;
        for (;;) {
            blend(x0, y0, r, g, b, a);
            if (x0 == x1 && y0 == y1) break;
            int e2 = 2 * err;
            if (e2 >= dy) { err += dy; x0 += sx; }
            if (e2 <= dx) { err += dx; y0 += sy; }
        }
    }
};

// ------------------------------------------------------------------ 5x7 font
// Only the glyphs ESP needs; avoids GDI text (GDI destroys the alpha channel).
static const uint8_t FONT[][5] = {
    {0x3E,0x51,0x49,0x45,0x3E}, // 0
    {0x00,0x42,0x7F,0x40,0x00}, // 1
    {0x42,0x61,0x51,0x49,0x46}, // 2
    {0x21,0x41,0x45,0x4B,0x31}, // 3
    {0x18,0x14,0x12,0x7F,0x10}, // 4
    {0x27,0x45,0x45,0x45,0x39}, // 5
    {0x3C,0x4A,0x49,0x49,0x30}, // 6
    {0x01,0x71,0x09,0x05,0x03}, // 7
    {0x36,0x49,0x49,0x49,0x36}, // 8
    {0x06,0x49,0x49,0x29,0x1E}, // 9
    {0x00,0x00,0x60,0x00,0x00}, // .
    {0x7F,0x41,0x41,0x41,0x3E}, // D
    {0x7F,0x09,0x09,0x09,0x06}, // E
    {0x7F,0x49,0x49,0x49,0x41}, // H
    {0x7F,0x02,0x0C,0x02,0x7F}, // M
};

static int fontGlyph(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    switch (c) {
        case '.': return 10;
        case 'D': return 11;
        case 'E': return 12;
        case 'H': return 13;
        case 'M': return 14;
        default:  return -1;
    }
}

static void drawText(Canvas& cv, int x, int y, const char* s, int scale,
                     uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    int cx = x;
    for (const char* p = s; *p; ++p) {
        int gi = fontGlyph(*p);
        if (gi < 0) { cx += 6 * scale; continue; }
        for (int col = 0; col < 5; ++col) {
            uint8_t bits = FONT[gi][col];
            for (int row = 0; row < 7; ++row) {
                if (bits & (1 << row)) {
                    cv.fillRect(cx + col * scale, y + row * scale,
                                cx + col * scale + scale - 1, y + row * scale + scale - 1,
                                r, g, b, a);
                }
            }
        }
        cx += 6 * scale;
    }
}

// ------------------------------------------------------------------ W2S
static bool w2s(const float* m, float wx, float wy, float wz, int sw, int sh, float* out) {
    float wclip = m[12] * wx + m[13] * wy + m[14] * wz + m[15];
    if (wclip < 1e-5f) return false;
    float sx = (m[0] * wx + m[1] * wy + m[2] * wz + m[3]) / wclip;
    float sy = (m[4] * wx + m[5] * wy + m[6] * wz + m[7]) / wclip;
    out[0] = sx * sw * 0.5f + sw * 0.5f;
    out[1] = -sy * sh * 0.5f + sh * 0.5f;
    return true;
}

// ------------------------------------------------------------------ feed reader
struct Feed {
    FeedHeader hdr{};
    std::vector<Entity> ents;
    bool ok = false;
};

static bool readFeed(const wchar_t* path, Feed& f) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD size = GetFileSize(h, nullptr);
    if (size < sizeof(FeedHeader)) { CloseHandle(h); return false; }
    static std::vector<uint8_t> buf;
    buf.resize(size);
    DWORD got = 0;
    BOOL r = ReadFile(h, buf.data(), size, &got, nullptr);
    CloseHandle(h);
    if (!r || got < sizeof(FeedHeader)) return false;
    std::memcpy(&f.hdr, buf.data(), sizeof(FeedHeader));
    if (std::memcmp(f.hdr.magic, "EF01", 4) != 0) return false;

    size_t stride = 0;
    if (f.hdr.version == 1) stride = sizeof(FeedEntityV1);
    else if (f.hdr.version == 2) stride = sizeof(FeedEntityV2);
    else return false;

    size_t need = sizeof(FeedHeader) + (size_t)f.hdr.count * stride;
    if (buf.size() < need) return false;

    f.ents.assign(f.hdr.count, Entity{});
    const uint8_t* p = buf.data() + sizeof(FeedHeader);
    for (uint32_t i = 0; i < f.hdr.count; ++i, p += stride) {
        Entity& e = f.ents[i];
        if (f.hdr.version == 1) {
            FeedEntityV1 v1;
            std::memcpy(&v1, p, sizeof(v1));
            e.x = v1.x; e.y = v1.y; e.z = v1.z;
            e.hp = v1.hp; e.hpMax = v1.hpMax; e.dist = v1.dist;
            e.team = v1.team; e.flags = v1.flags;
            std::memcpy(e.name, v1.name, sizeof(e.name));
        } else {
            FeedEntityV2 v2;
            std::memcpy(&v2, p, sizeof(v2));
            e.x = v2.x; e.y = v2.y; e.z = v2.z;
            e.hp = v2.hp; e.hpMax = v2.hpMax; e.dist = v2.dist;
            e.team = v2.team; e.flags = v2.flags; e.boneMask = v2.boneMask;
            std::memcpy(e.name, v2.name, sizeof(e.name));
            std::memcpy(e.bones, v2.bones, sizeof(e.bones));
        }
    }
    f.ok = true;
    return true;
}

// ------------------------------------------------------------------ config
struct Cfg {
    const wchar_t* feed = L"C:\\ProgramData\\sc_feed.bin";
    int   boxAlpha = 200;
    int   headUnits = 180;          // character height in uu (180 = 1.8 m, 100 uu/m)
    float boxWidthRatio = 0.42f;
    bool  visible = true;
    bool  excludeCapture = false;
    bool  debug = false;
    bool  skeleton = true;
};

// ------------------------------------------------------------------ window
static const wchar_t* kWndClass = L"hpx_overlay_wnd";

struct WindowState {
    HWND hwnd = nullptr;
    HDC  memDC = nullptr;
    HBITMAP dib = nullptr;
    void* bits = nullptr;
    int w = 0, h = 0;
    POINT origin{};
};

static void ensureDib(WindowState& ws, int w, int h) {
    if (ws.w == w && ws.h == h && ws.dib) return;
    if (ws.dib) { DeleteObject(ws.dib); ws.dib = nullptr; }
    if (ws.memDC) { DeleteDC(ws.memDC); ws.memDC = nullptr; }

    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;         // top-down
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    HDC screen = GetDC(nullptr);
    ws.memDC = CreateCompatibleDC(screen);
    ws.dib = CreateDIBSection(ws.memDC, &bi, DIB_RGB_COLORS, &ws.bits, nullptr, 0);
    if (ws.dib) SelectObject(ws.memDC, ws.dib);
    ReleaseDC(nullptr, screen);

    ws.w = w; ws.h = h;
}

static void present(WindowState& ws, Canvas& cv) {
    HDC screen = GetDC(nullptr);
    POINT src{0, 0};
    SIZE size{cv.w, cv.h};
    BLENDFUNCTION bf{AC_SRC_OVER, 0, 255, AC_SRC_ALPHA};
    UpdateLayeredWindow(ws.hwnd, screen, &ws.origin, &size, ws.memDC, &src, 0, &bf, ULW_ALPHA);
    ReleaseDC(nullptr, screen);
}

static HWND findGameWindow() {
    HWND h = FindWindowW(L"UnrealWindow", nullptr);      // UE4 window class
    if (h) return h;
    h = FindWindowW(nullptr, L"和平精英");
    if (h) return h;
    return GetForegroundWindow();
}

static bool syncToGame(WindowState& ws) {
    HWND g = findGameWindow();
    if (!g) return false;
    RECT rc{};
    if (!GetClientRect(g, &rc)) return false;
    POINT tl{rc.left, rc.top};
    ClientToScreen(g, &tl);
    int cw = rc.right - rc.left, ch = rc.bottom - rc.top;
    if (cw < 64 || ch < 64) return false;
    ensureDib(ws, cw, ch);
    ws.origin = tl;
    return ws.bits != nullptr;
}

// ------------------------------------------------------------------ drawing
// skeleton edges over the 8 slots: head-chest-pelvis, chest-arms, pelvis-legs, pelvis-root
static const int SKEL_EDGES[][2] = {
    {0, 1}, {1, 2}, {1, 3}, {1, 4}, {2, 5}, {2, 6}, {2, 7},
};

static void drawSkeleton(Canvas& cv, const float* m, const Entity& e, uint8_t r, uint8_t g, uint8_t b) {
    if (!(e.boneMask & 1u)) return;
    float sp[BONE_SLOTS][2];
    bool ok[BONE_SLOTS] = {false};
    for (int i = 0; i < BONE_SLOTS; ++i) {
        const float* w = e.bones[i];
        if (w[0] == 0.0f && w[1] == 0.0f && w[2] == 0.0f) continue;
        ok[i] = w2s(m, w[0], w[1], w[2], cv.w, cv.h, sp[i]);
    }
    for (size_t k = 0; k < sizeof(SKEL_EDGES) / sizeof(SKEL_EDGES[0]); ++k) {
        int a = SKEL_EDGES[k][0], b2 = SKEL_EDGES[k][1];
        if (!ok[a] || !ok[b2]) continue;
        cv.line((int)sp[a][0], (int)sp[a][1], (int)sp[b2][0], (int)sp[b2][1], r, g, b, 190);
    }
    for (int i = 0; i < BONE_SLOTS; ++i) {
        if (!ok[i]) continue;
        cv.fillRect((int)sp[i][0] - 1, (int)sp[i][1] - 1, (int)sp[i][0] + 1, (int)sp[i][1] + 1, r, g, b, 210);
    }
}

static void drawEsp(Canvas& cv, const Feed& f, const Cfg& cfg) {
    if (!f.ok) return;
    const float* m = f.hdr.matrix;
    char text[64];

    for (size_t i = 0; i < f.ents.size(); ++i) {
        const Entity& e = f.ents[i];
        float feet[2], head[2];
        if (!w2s(m, e.x, e.y, e.z, cv.w, cv.h, feet)) continue;
        if (!w2s(m, e.x, e.y, e.z + (float)cfg.headUnits, cv.w, cv.h, head)) continue;
        float hgt = feet[1] - head[1];
        if (hgt < 4.0f || hgt > (float)cv.h) continue;
        float wid = hgt * cfg.boxWidthRatio;
        int x0 = (int)(head[0] - wid * 0.5f), x1 = (int)(head[0] + wid * 0.5f);
        int y0 = (int)head[1], y1 = (int)feet[1];
        if (x1 < 0 || x0 > cv.w || y1 < 0 || y0 > cv.h) continue;

        bool enemy = (e.flags & 1u) != 0;
        uint8_t r = enemy ? 255 : 90, g = enemy ? 60 : 200, b = enemy ? 60 : 255;

        if (cfg.skeleton) drawSkeleton(cv, m, e, r, g, b);

        cv.rect(x0 - 1, y0 - 1, x1 + 1, y1 + 1, 0, 0, 0, 120);   // outline
        cv.rect(x0, y0, x1, y1, r, g, b, (uint8_t)cfg.boxAlpha);

        if (e.hpMax > 0.0f) {
            float frac = e.hp / e.hpMax;
            if (frac < 0.0f) frac = 0.0f;
            if (frac > 1.0f) frac = 1.0f;
            int bx = x0 - 5;
            cv.fillRect(bx, y0, bx + 2, y1, 0, 0, 0, 120);
            int top = y1 - (int)(hgt * frac);
            uint8_t hr = (uint8_t)(255.0f * (1.0f - frac));
            uint8_t hg = (uint8_t)(255.0f * frac);
            cv.fillRect(bx, top, bx + 2, y1, hr, hg, 40, 220);
        }

        float meters = e.dist / 100.0f;   // 100 uu = 1 m for mobile-derived UE4 projects
        std::snprintf(text, sizeof(text), "%dM", (int)(meters + 0.5f));
        drawText(cv, (x0 + x1) / 2 - (int)std::strlen(text) * 3, y1 + 3, text, 1, 235, 235, 235, 230);
    }
}

// ------------------------------------------------------------------ debug aids
// --debug: 200px grid + center crosshair + projected world axes.
// Axis markers are the fastest way to see a wrong matrix (mirrored Z, swapped Y/X,
// or a transposed layout): the three lines must fan out toward the horizon, not
// converge or point backwards.
static void drawDebug(Canvas& cv, const Feed& f) {
    for (int x = 0; x < cv.w; x += 100)
        cv.line(x, 0, x, cv.h - 1, 200, 200, 200, 14);
    for (int y = 0; y < cv.h; y += 100)
        cv.line(0, y, cv.w - 1, y, 200, 200, 200, 14);

    int cx = cv.w / 2, cy = cv.h / 2;
    cv.line(cx - 40, cy, cx + 40, cy, 0, 255, 120, 140);
    cv.line(cx, cy - 40, cx, cy + 40, 0, 255, 120, 140);

    if (!f.ok) return;
    float m[16];
    std::memcpy(m, f.hdr.matrix, sizeof(m));
    bool nonzero = false;
    for (int i = 0; i < 16; ++i) if (m[i] != 0.0f) nonzero = true;
    if (!nonzero) return;

    float o[2], p[2];
    if (!w2s(m, 0, 0, 0, cv.w, cv.h, o)) return;
    cv.fillRect((int)o[0] - 3, (int)o[1] - 3, (int)o[0] + 3, (int)o[1] + 3, 255, 255, 255, 220);
    if (w2s(m, 2000, 0, 0, cv.w, cv.h, p))
        cv.line((int)o[0], (int)o[1], (int)p[0], (int)p[1], 255, 70, 70, 220);   // +X red
    if (w2s(m, 0, 2000, 0, cv.w, cv.h, p))
        cv.line((int)o[0], (int)o[1], (int)p[0], (int)p[1], 70, 255, 70, 220);   // +Y green
    if (w2s(m, 0, 0, 2000, cv.w, cv.h, p))
        cv.line((int)o[0], (int)o[1], (int)p[0], (int)p[1], 70, 70, 255, 220);   // +Z blue
}

// ------------------------------------------------------------------ main
static LRESULT CALLBACK wndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    (void)h; (void)wp; (void)lp;
    return DefWindowProcW(h, msg, wp, lp);
}

// ------------------------------------------------------------------ demo / self-test
// Draws a synthetic frame so the renderer can be verified without a game.
// Run: overlay.exe --shot demo.bmp
static void fillDemo(Canvas& cv, const Cfg& cfg) {
    struct Demo { int cx, top, bottom, hp, hpMax; bool enemy; float dist; };
    const Demo d[] = {
        {260, 120, 300,  62, 100, true,  1830.0f},
        {640,  90, 330,  94, 100, false, 2210.0f},
        {980, 200, 330,  18, 100, true,   760.0f},
    };
    for (const Demo& e : d) {
        float hgt = (float)(e.bottom - e.top);
        float wid = hgt * cfg.boxWidthRatio;
        int x0 = (int)(e.cx - wid * 0.5f), x1 = (int)(e.cx + wid * 0.5f);
        int y0 = e.top, y1 = e.bottom;
        uint8_t r = e.enemy ? 255 : 90, g = e.enemy ? 60 : 200, b = e.enemy ? 60 : 255;
        cv.rect(x0 - 1, y0 - 1, x1 + 1, y1 + 1, 0, 0, 0, 120);
        cv.rect(x0, y0, x1, y1, r, g, b, (uint8_t)cfg.boxAlpha);

        float frac = (float)e.hp / (float)e.hpMax;
        int bx = x0 - 5;
        cv.fillRect(bx, y0, bx + 2, y1, 0, 0, 0, 120);
        int top = y1 - (int)(hgt * frac);
        cv.fillRect(bx, top, bx + 2, y1, (uint8_t)(255.0f * (1.0f - frac)), (uint8_t)(255.0f * frac), 40, 220);

        char text[16];
        std::snprintf(text, sizeof(text), "%dM", (int)(e.dist / 100.0f + 0.5f));
        drawText(cv, (x0 + x1) / 2 - (int)std::strlen(text) * 3, y1 + 3, text, 1, 235, 235, 235, 230);
    }
}

static bool writeBmp(const char* path, const Canvas& cv) {
    // 32bpp BGRA, bottom-up BMP (our buffer is BGRA premultiplied; alpha kept in file)
    const int w = cv.w, h = cv.h;
    const DWORD imgSize = (DWORD)w * h * 4;
    BITMAPFILEHEADER fh{};
    BITMAPINFOHEADER ih{};
    fh.bfType = 0x4D42;
    fh.bfOffBits = sizeof(fh) + sizeof(ih);
    fh.bfSize = fh.bfOffBits + imgSize;
    ih.biSize = sizeof(ih);
    ih.biWidth = w;
    ih.biHeight = h;              // positive = bottom-up
    ih.biPlanes = 1;
    ih.biBitCount = 32;
    ih.biCompression = BI_RGB;
    ih.biSizeImage = imgSize;

    FILE* f = nullptr;
    if (fopen_s(&f, path, "wb") != 0 || !f) return false;
    fwrite(&fh, sizeof(fh), 1, f);
    fwrite(&ih, sizeof(ih), 1, f);
    for (int y = h - 1; y >= 0; --y)
        fwrite(&cv.px[(size_t)y * w], 4, (size_t)w, f);
    fclose(f);
    return true;
}

int wmain(int argc, wchar_t** argv) {
    Cfg cfg;
    const wchar_t* shotPath = nullptr;
    bool renderFeed = false;
    for (int i = 1; i < argc; ++i) {
        if (!wcscmp(argv[i], L"--hide-capture")) cfg.excludeCapture = true;
        else if (!wcscmp(argv[i], L"--head") && i + 1 < argc) cfg.headUnits = _wtoi(argv[++i]);
        else if (!wcscmp(argv[i], L"--feed") && i + 1 < argc) cfg.feed = argv[++i];
        else if (!wcscmp(argv[i], L"--shot") && i + 1 < argc) shotPath = argv[++i];
        else if (!wcscmp(argv[i], L"--debug")) cfg.debug = true;
        else if (!wcscmp(argv[i], L"--no-skeleton")) cfg.skeleton = false;
        else if (!wcscmp(argv[i], L"--render")) renderFeed = true;
    }

    // self-test: render one synthetic frame to BMP, no window, no game
    if (shotPath) {
        Canvas demo;
        demo.resize(1280, 720);
        demo.clear();
        if (renderFeed) {
            // --render <feed.bin>：走真实 feed 解析 + 真实 drawEsp（含骨骼）
            Feed rd;
            if (!readFeed(cfg.feed, rd)) {
                std::printf("feed read failed: %ls\n", cfg.feed);
                return 3;
            }
            demo.resize((int)(rd.hdr.screenW ? rd.hdr.screenW : 1280),
                        (int)(rd.hdr.screenH ? rd.hdr.screenH : 720));
            std::printf("feed ver=%u count=%u %ux%u\n",
                        rd.hdr.version, rd.hdr.count, rd.hdr.screenW, rd.hdr.screenH);
            drawEsp(demo, rd, cfg);
            if (cfg.debug) drawDebug(demo, rd);
        } else {
            fillDemo(demo, cfg);
            if (cfg.debug) drawDebug(demo, Feed{});
        }
        char narrow[512];
        WideCharToMultiByte(CP_ACP, 0, shotPath, -1, narrow, sizeof(narrow), nullptr, nullptr);
        bool ok = writeBmp(narrow, demo);
        std::printf("shot %s -> %s\n", ok ? "OK" : "FAILED", narrow);
        return ok ? 0 : 2;
    }

    HINSTANCE inst = GetModuleHandleW(nullptr);
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wndProc;
    wc.hInstance = inst;
    wc.lpszClassName = kWndClass;
    RegisterClassExW(&wc);

    WindowState ws;
    ws.hwnd = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        kWndClass, L"overlay", WS_POPUP,
        0, 0, 640, 480, nullptr, nullptr, inst, nullptr);
    if (!ws.hwnd) { std::printf("CreateWindowEx failed: %lu\n", GetLastError()); return 1; }
    ShowWindow(ws.hwnd, SW_SHOWNOACTIVATE);

    if (cfg.excludeCapture) {
        typedef BOOL (WINAPI *PFN_SWDA)(HWND, DWORD);
        if (HMODULE u = GetModuleHandleW(L"user32.dll")) {
            auto fn = (PFN_SWDA)(void*)GetProcAddress(u, "SetWindowDisplayAffinity");
            if (fn) fn(ws.hwnd, 0x00000011);   // WDA_EXCLUDEFROMCAPTURE
        }
    }

    Canvas cv;
    Feed feed;
    bool lastVisible = true;
    int frame = 0;

    for (;;) {
        if (GetAsyncKeyState(VK_F3) & 0x8000) break;

        if (GetAsyncKeyState(VK_F1) & 0x8000) {
            static DWORD lastF1 = 0;
            DWORD now = GetTickCount();
            if (now - lastF1 > 250) { cfg.visible = !cfg.visible; lastF1 = now; }
        }
        if (GetAsyncKeyState(VK_F2) & 0x8000) syncToGame(ws);

        if (++frame % 120 == 0 || ws.w == 0) syncToGame(ws);
        if (ws.w < 64) { Sleep(50); continue; }

        readFeed(cfg.feed, feed);

        if (cfg.visible != lastVisible) {
            ShowWindow(ws.hwnd, cfg.visible ? SW_SHOWNOACTIVATE : SW_HIDE);
            lastVisible = cfg.visible;
        }
        if (!cfg.visible) { Sleep(16); continue; }

        cv.resize(ws.w, ws.h);
        cv.clear();
        if (feed.ok) drawEsp(cv, feed, cfg);
        if (cfg.debug) drawDebug(cv, feed);

        std::memcpy(ws.bits, cv.px.data(), (size_t)cv.w * cv.h * 4);
        present(ws, cv);

        Sleep(8);
    }

    if (ws.dib) DeleteObject(ws.dib);
    if (ws.memDC) DeleteDC(ws.memDC);
    DestroyWindow(ws.hwnd);
    return 0;
}
