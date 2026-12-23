#import <Cocoa/Cocoa.h>
#import <QuartzCore/CAMetalLayer.h>
#include <unistd.h>
#include <pthread.h>
#include "runtime.h"

@class AWWindowDelegate;

static NSWindow *g_window = nil;
static CAMetalLayer *g_metal_layer = nil;
static AWWindowDelegate *g_window_delegate = nil;
static int g_should_quit = 0;
static uint8_t g_key_state[256];
static pthread_mutex_t g_key_lock = PTHREAD_MUTEX_INITIALIZER;

void *aw_get_metal_layer(void) { return (__bridge void *)g_metal_layer; }
void *aw_get_nswindow(void) { return (__bridge void *)g_window; }

static void aw_sync_metal_layer(void) {
    if (!g_window || !g_metal_layer) return;
    NSView *cv = g_window.contentView;
    if (!cv) return;
    NSRect bounds = cv.bounds;
    CGFloat scale = g_window.backingScaleFactor;
    if (scale <= 0.0) scale = 1.0;
    g_metal_layer.frame = bounds;
    g_metal_layer.contentsScale = scale;
    CGFloat dw = bounds.size.width * scale;
    CGFloat dh = bounds.size.height * scale;
    if (dw < 1.0) dw = 1.0;
    if (dh < 1.0) dh = 1.0;
    g_metal_layer.drawableSize = CGSizeMake(dw, dh);
}

static CGFloat aw_primary_screen_height(void) {
    NSArray<NSScreen *> *screens = [NSScreen screens];
    if (screens.count > 0) return screens.firstObject.frame.size.height;
    NSScreen *main = [NSScreen mainScreen];
    return main ? main.frame.size.height : 720.0;
}

static uint8_t aw_macos_keycode_to_vk(unsigned short keyCode) {
    switch (keyCode) {
        // Letters A-Z
        case 0x00: return 'A';
        case 0x0B: return 'B';
        case 0x08: return 'C';
        case 0x02: return 'D';
        case 0x0E: return 'E';
        case 0x03: return 'F';
        case 0x05: return 'G';
        case 0x04: return 'H';
        case 0x22: return 'I';
        case 0x26: return 'J';
        case 0x28: return 'K';
        case 0x25: return 'L';
        case 0x2E: return 'M';
        case 0x2D: return 'N';
        case 0x1F: return 'O';
        case 0x23: return 'P';
        case 0x0C: return 'Q';
        case 0x0F: return 'R';
        case 0x01: return 'S';
        case 0x11: return 'T';
        case 0x20: return 'U';
        case 0x09: return 'V';
        case 0x0D: return 'W';
        case 0x07: return 'X';
        case 0x10: return 'Y';
        case 0x06: return 'Z';

        // Digits 0-9
        case 0x1D: return '0';
        case 0x12: return '1';
        case 0x13: return '2';
        case 0x14: return '3';
        case 0x15: return '4';
        case 0x17: return '5';
        case 0x16: return '6';
        case 0x1A: return '7';
        case 0x1C: return '8';
        case 0x19: return '9';

        // Arrows
        case 0x7B: return 0x25; // VK_LEFT
        case 0x7E: return 0x26; // VK_UP
        case 0x7C: return 0x27; // VK_RIGHT
        case 0x7D: return 0x28; // VK_DOWN

        // Navigation / editing / control
        case 0x31: return 0x20; // VK_SPACE
        case 0x24: return 0x0D; // VK_RETURN
        case 0x4C: return 0x0D; // VK_RETURN (numpad enter)
        case 0x35: return 0x1B; // VK_ESCAPE
        case 0x30: return 0x09; // VK_TAB
        case 0x33: return 0x08; // VK_BACK
        case 0x75: return 0x2E; // VK_DELETE
        case 0x73: return 0x24; // VK_HOME
        case 0x77: return 0x23; // VK_END
        case 0x74: return 0x21; // VK_PRIOR (Page Up)
        case 0x79: return 0x22; // VK_NEXT (Page Down)

        // Modifiers
        case 0x38: return 0xA0; // VK_LSHIFT
        case 0x3C: return 0xA1; // VK_RSHIFT
        case 0x3B: return 0xA2; // VK_LCONTROL
        case 0x3E: return 0xA3; // VK_RCONTROL
        case 0x3A: return 0xA4; // VK_LMENU (Left Alt/Option)
        case 0x3D: return 0xA5; // VK_RMENU (Right Alt/Option)
        case 0x39: return 0x14; // VK_CAPITAL (Caps Lock)

        // Function keys F1-F12
        case 0x7A: return 0x70; // VK_F1
        case 0x78: return 0x71; // VK_F2
        case 0x63: return 0x72; // VK_F3
        case 0x76: return 0x73; // VK_F4
        case 0x60: return 0x74; // VK_F5
        case 0x61: return 0x75; // VK_F6
        case 0x62: return 0x76; // VK_F7
        case 0x64: return 0x77; // VK_F8
        case 0x65: return 0x78; // VK_F9
        case 0x6D: return 0x79; // VK_F10
        case 0x67: return 0x7A; // VK_F11
        case 0x6F: return 0x7B; // VK_F12

        default: return 0;
    }
}

static void aw_set_vk_state(uint8_t vk, int down) {
    if (vk == 0) return;
    pthread_mutex_lock(&g_key_lock);
    if (down) {
        if (!(g_key_state[vk] & 0x80)) g_key_state[vk] ^= 0x01;
        g_key_state[vk] |= 0x80;
    } else {
        g_key_state[vk] &= ~0x80;
    }
    pthread_mutex_unlock(&g_key_lock);
}

static void aw_handle_key_event(NSEvent *ev) {
    NSEventType type = ev.type;
    if (type == NSEventTypeKeyDown || type == NSEventTypeKeyUp) {
        uint8_t vk = aw_macos_keycode_to_vk(ev.keyCode);
        aw_set_vk_state(vk, type == NSEventTypeKeyDown);
    } else if (type == NSEventTypeFlagsChanged) {
        NSEventModifierFlags flags = ev.modifierFlags;
        int shiftDown = (flags & NSEventModifierFlagShift) != 0;
        int ctrlDown  = (flags & NSEventModifierFlagControl) != 0;
        int altDown   = (flags & NSEventModifierFlagOption) != 0;
        int capsOn    = (flags & NSEventModifierFlagCapsLock) != 0;

        aw_set_vk_state(0x10, shiftDown); // VK_SHIFT
        aw_set_vk_state(0x11, ctrlDown);  // VK_CONTROL
        aw_set_vk_state(0x12, altDown);   // VK_MENU

        uint8_t vk = aw_macos_keycode_to_vk(ev.keyCode);
        if (vk == 0xA0 || vk == 0xA1) {
            if (!shiftDown) {
                aw_set_vk_state(0xA0, 0);
                aw_set_vk_state(0xA1, 0);
            } else {
                aw_set_vk_state(vk, (g_key_state[vk] & 0x80) ? 0 : 1);
            }
        } else if (vk == 0xA2 || vk == 0xA3) {
            if (!ctrlDown) {
                aw_set_vk_state(0xA2, 0);
                aw_set_vk_state(0xA3, 0);
            } else {
                aw_set_vk_state(vk, (g_key_state[vk] & 0x80) ? 0 : 1);
            }
        } else if (vk == 0xA4 || vk == 0xA5) {
            if (!altDown) {
                aw_set_vk_state(0xA4, 0);
                aw_set_vk_state(0xA5, 0);
            } else {
                aw_set_vk_state(vk, (g_key_state[vk] & 0x80) ? 0 : 1);
            }
        } else if (vk == 0x14) {
            pthread_mutex_lock(&g_key_lock);
            g_key_state[0x14] = capsOn ? (0x80 | 0x01) : 0x00;
            pthread_mutex_unlock(&g_key_lock);
        }
    }
}

@interface AWWindowDelegate : NSObject <NSWindowDelegate>
@end

@implementation AWWindowDelegate
- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    g_should_quit = 1;
}

- (void)windowDidResize:(NSNotification *)notification {
    (void)notification;
    aw_sync_metal_layer();
}

- (void)windowDidChangeBackingProperties:(NSNotification *)notification {
    (void)notification;
    aw_sync_metal_layer();
}

- (void)windowDidResignKey:(NSNotification *)notification {
    (void)notification;
    pthread_mutex_lock(&g_key_lock);
    memset(g_key_state, 0, sizeof(g_key_state));
    pthread_mutex_unlock(&g_key_lock);
}
@end

static void u_RegisterClassExA(CPUState *s) { (void)s; ret_u64(s, 1); }
static void u_LoadCursorA(CPUState *s) { (void)s; ret_u64(s, 1); }
static void u_LoadIconA(CPUState *s) { (void)s; ret_u64(s, 1); }
static void u_SetCursor(CPUState *s) { (void)s; ret_u64(s, 1); }
static void u_ShowCursor(CPUState *s) { (void)s; ret_u64(s, 1); }
static void u_DefWindowProcA(CPUState *s) { (void)s; ret_u64(s, 0); }
static void u_PostQuitMessage(CPUState *s) { (void)s; g_should_quit = 1; }
static void u_SetWindowLongA(CPUState *s) { (void)s; ret_u64(s, 0); }
static void u_GetWindowLongA(CPUState *s) { (void)s; ret_u64(s, 0); }
static void u_SetWindowPos(CPUState *s) { (void)s; ret_u64(s, 1); }
static void u_SetFocus(CPUState *s) { ret_u64(s, arg_u64(s, 0)); }
static void u_SetForegroundWindow(CPUState *s) { (void)s; ret_u64(s, 1); }
static void u_GetForegroundWindow(CPUState *s) { (void)s; ret_u64(s, 0x4001); }
static void u_AttachThreadInput(CPUState *s) { (void)s; ret_u64(s, 1); }
static void u_MonitorFromWindow(CPUState *s) { (void)s; ret_u64(s, 0x5001); }
static void u_GetMonitorInfoA(CPUState *s) {
    uint8_t *mi = arg_ptr(s, 1);
    if (mi) {
        int32_t *r = (int32_t *)(mi + 4);
        NSScreen *scr = [NSScreen mainScreen];
        NSRect f = scr ? scr.frame : NSMakeRect(0, 0, 1280, 720);
        r[0] = 0; r[1] = 0; r[2] = (int32_t)f.size.width; r[3] = (int32_t)f.size.height;
        r[4] = 0; r[5] = 0; r[6] = (int32_t)f.size.width; r[7] = (int32_t)f.size.height;
        *(uint32_t *)(mi + 36) = 1;
    }
    ret_u64(s, 1);
}
static void u_AdjustWindowRect(CPUState *s) { (void)s; ret_u64(s, 1); }
static void u_GetWindowRect(CPUState *s) {
    int32_t *r = arg_ptr(s, 1);
    if (r) {
        if (g_window) {
            NSRect f = g_window.frame;
            CGFloat screenH = aw_primary_screen_height();
            r[0] = (int32_t)f.origin.x;
            r[1] = (int32_t)(screenH - (f.origin.y + f.size.height));
            r[2] = (int32_t)(f.origin.x + f.size.width);
            r[3] = (int32_t)(screenH - f.origin.y);
        } else {
            r[0] = 0; r[1] = 0; r[2] = 1280; r[3] = 720;
        }
    }
    ret_u64(s, 1);
}
static void u_GetWindowPlacement(CPUState *s) {
    uint8_t *wp = arg_ptr(s, 1);
    if (wp) memset(wp, 0, 44);
    ret_u64(s, 1);
}
static void u_SetWindowPlacement(CPUState *s) { (void)s; ret_u64(s, 1); }
static void u_GetKeyboardState(CPUState *s) {
    uint8_t *out = arg_ptr(s, 0);
    if (out) {
        pthread_mutex_lock(&g_key_lock);
        memcpy(out, g_key_state, 256);
        pthread_mutex_unlock(&g_key_lock);
    }
    ret_u64(s, 1);
}
static void u_GetCursorPos(CPUState *s) {
    int32_t *pt = arg_ptr(s, 0);
    if (pt) {
        @autoreleasepool {
            NSPoint screenPt = [NSEvent mouseLocation];
            CGFloat screenH = aw_primary_screen_height();
            pt[0] = (int32_t)llround(screenPt.x);
            pt[1] = (int32_t)llround(screenH - screenPt.y);
        }
    }
    ret_u64(s, 1);
}
static void u_ScreenToClient(CPUState *s) {
    int32_t *pt = arg_ptr(s, 1);
    if (pt && g_window && g_window.contentView) {
        @autoreleasepool {
            CGFloat screenH = aw_primary_screen_height();
            NSPoint appKitScreenPt = NSMakePoint((CGFloat)pt[0], screenH - (CGFloat)pt[1]);
            NSPoint winPt = [g_window convertPointFromScreen:appKitScreenPt];
            NSView *cv = g_window.contentView;
            NSPoint localPt = [cv convertPoint:winPt fromView:nil];
            pt[0] = (int32_t)llround(localPt.x);
            pt[1] = (int32_t)llround(cv.bounds.size.height - localPt.y);
        }
    }
    ret_u64(s, 1);
}
static void u_GetCursorInfo(CPUState *s) {
    uint32_t *ci = arg_ptr(s, 0);
    if (ci) ci[1] = 0;
    ret_u64(s, 1);
}
static void u_MessageBoxA(CPUState *s) {
    const char *text = arg_ptr(s, 1);
    const char *cap = arg_ptr(s, 2);
    fprintf(stderr, "[MessageBoxA] %s: %s\n", cap ? cap : "", text ? text : "");
    ret_u64(s, 1); // IDOK
}

static void u_CreateWindowExA(CPUState *s) {
    const char *title = arg_ptr(s, 2);
    int w = (int)arg_u32(s, 6);
    int h = (int)arg_u32(s, 7);
    if (w <= 0 || w > 4096) w = 1280;
    if (h <= 0 || h > 4096) h = 720;
    fprintf(stderr, "[USER32] CreateWindowExA(\"%s\", %dx%d) -> creating native Cocoa/Metal window!\n",
            title ? title : "Animal Well", w, h);

    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        NSRect rect = NSMakeRect(100, 100, w, h);
        NSUInteger style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                           NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable;
        g_window = [[NSWindow alloc] initWithContentRect:rect
                                               styleMask:style
                                                 backing:NSBackingStoreBuffered
                                                   defer:NO];
        g_window_delegate = [[AWWindowDelegate alloc] init];
        [g_window setDelegate:g_window_delegate];
        [g_window setTitle:[NSString stringWithUTF8String:(title ? title : "ANIMAL WELL (Native ARM64)")]];
        g_metal_layer = [CAMetalLayer layer];
        g_metal_layer.framebufferOnly = YES;
        g_window.contentView.wantsLayer = YES;
        g_window.contentView.layer = g_metal_layer;
        aw_sync_metal_layer();
        [g_window center];
        [g_window makeKeyAndOrderFront:nil];
        [NSApp activateIgnoringOtherApps:YES];
    }
    ret_u64(s, 0x4001);
}

static void u_ShowWindow(CPUState *s) {
    (void)s;
    @autoreleasepool {
        if (g_window) [g_window makeKeyAndOrderFront:nil];
    }
    ret_u64(s, 1);
}

static void u_PeekMessageA(CPUState *s) {
    uint8_t *msg = arg_ptr(s, 0);
    int had_event = 0;
    @autoreleasepool {
        NSEvent *ev;
        while ((ev = [NSApp nextEventMatchingMask:NSEventMaskAny
                                        untilDate:nil
                                           inMode:NSDefaultRunLoopMode
                                          dequeue:YES]) != nil) {
            had_event = 1;
            NSEventType t = ev.type;
            if (t == NSEventTypeKeyDown || t == NSEventTypeKeyUp || t == NSEventTypeFlagsChanged) {
                aw_handle_key_event(ev);
                // Let Command-modified shortcuts (e.g. Cmd+Q, Cmd+W) reach the app menu.
                if ((ev.modifierFlags & NSEventModifierFlagCommand) != 0) {
                    [NSApp sendEvent:ev];
                }
            } else {
                [NSApp sendEvent:ev];
            }
        }
        aw_sync_metal_layer();
    }
    if (g_should_quit && msg) {
        memset(msg, 0, 48);
        *(uint32_t *)(msg + 8) = 0x0012; // WM_QUIT
        ret_u64(s, 1);
        return;
    }
    if (!had_event) {
        usleep(1000);
    }
    ret_u64(s, 0);
}
static void u_TranslateMessage(CPUState *s) { (void)s; ret_u64(s, 0); }
static void u_DispatchMessageA(CPUState *s) { (void)s; ret_u64(s, 0); }

WinThunk user32_lookup(const char *name) {
#define M(fn) if (strcmp(name, #fn) == 0) return u_##fn
    M(RegisterClassExA);
    M(CreateWindowExA);
    M(ShowWindow);
    M(PeekMessageA);
    M(TranslateMessage);
    M(DispatchMessageA);
    M(DefWindowProcA);
    M(PostQuitMessage);
    M(LoadCursorA);
    M(LoadIconA);
    M(SetCursor);
    M(ShowCursor);
    M(SetWindowLongA);
    M(GetWindowLongA);
    M(SetWindowPos);
    M(SetFocus);
    M(SetForegroundWindow);
    M(GetForegroundWindow);
    M(AttachThreadInput);
    M(MonitorFromWindow);
    M(GetMonitorInfoA);
    M(AdjustWindowRect);
    M(GetWindowRect);
    M(GetWindowPlacement);
    M(SetWindowPlacement);
    M(GetKeyboardState);
    M(GetCursorPos);
    M(ScreenToClient);
    M(GetCursorInfo);
    M(MessageBoxA);
#undef M
    return NULL;
}
