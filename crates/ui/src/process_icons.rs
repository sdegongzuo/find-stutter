use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

type IconPixels = slint::SharedPixelBuffer<slint::Rgba8Pixel>;
const MAX_CACHED_ICONS: usize = 512;
const MAX_CACHED_ICON_BYTES: usize = 2 * 1024 * 1024;

struct CachedIcon {
    pixels: Option<IconPixels>,
    last_used: Instant,
}

#[derive(Default)]
struct IconCache {
    entries: HashMap<String, CachedIcon>,
    bytes: usize,
}

impl IconCache {
    fn get(&mut self, key: &str) -> Option<Option<IconPixels>> {
        let cached = self.entries.get_mut(key)?;
        cached.last_used = Instant::now();
        Some(cached.pixels.clone())
    }

    fn insert(&mut self, key: String, pixels: Option<IconPixels>) {
        let bytes = pixels.as_ref().map_or(0, |icon| icon.as_bytes().len());
        if bytes > MAX_CACHED_ICON_BYTES {
            return;
        }
        while self.entries.len() >= MAX_CACHED_ICONS || self.bytes + bytes > MAX_CACHED_ICON_BYTES {
            let Some((oldest, _)) = self.entries.iter().min_by_key(|(_, icon)| icon.last_used) else {
                break;
            };
            let oldest = oldest.clone();
            if let Some(removed) = self.entries.remove(&oldest) {
                self.bytes -= removed.pixels.map_or(0, |icon| icon.as_bytes().len());
            }
        }
        self.bytes += bytes;
        self.entries.insert(key, CachedIcon { pixels, last_used: Instant::now() });
    }
}

static ICON_CACHE: OnceLock<Mutex<IconCache>> = OnceLock::new();
static DEFAULT_EXE_ICON: OnceLock<Option<IconPixels>> = OnceLock::new();

fn default_exe_icon() -> Option<IconPixels> {
    DEFAULT_EXE_ICON
        .get_or_init(|| extract_generic_exe_icon(32))
        .clone()
}

pub fn icon_for_exe_path(path: &str) -> Option<IconPixels> {
    let key = path.trim().to_ascii_lowercase();
    if key.is_empty() {
        return default_exe_icon();
    }
    let cache = ICON_CACHE.get_or_init(|| Mutex::new(IconCache::default()));
    if let Some(cached) = cache.lock().unwrap().get(&key) {
        return cached.or_else(default_exe_icon);
    }
    let extracted = extract_icon_from_path(path.trim(), 32);
    let mut cache = cache.lock().unwrap();
    if let Some(cached) = cache.get(&key) {
        return cached.or_else(default_exe_icon);
    }
    cache.insert(key, extracted.clone());
    extracted.or_else(default_exe_icon)
}

pub fn ui_icon(exe_path: Option<&str>) -> Option<slint::Image> {
    exe_path.map_or_else(default_exe_icon, icon_for_exe_path)
        .map(slint::Image::from_rgba8)
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn extract_generic_exe_icon(size: i32) -> Option<IconPixels> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
    use windows::Win32::UI::Shell::{
        SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGFI_USEFILEATTRIBUTES,
    };
    use windows::Win32::UI::WindowsAndMessaging::DestroyIcon;

    let ext = wide(".exe");
    let mut info = SHFILEINFOW::default();
    let ok = unsafe {
        SHGetFileInfoW(
            PCWSTR(ext.as_ptr()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&mut info),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON | SHGFI_USEFILEATTRIBUTES,
        )
    };
    if ok == 0 || info.hIcon.is_invalid() {
        return None;
    }
    let rgba = hicon_to_rgba(info.hIcon, size);
    unsafe {
        let _ = DestroyIcon(info.hIcon);
    }
    rgba
}

#[cfg(not(windows))]
fn extract_generic_exe_icon(_size: i32) -> Option<IconPixels> {
    None
}

#[cfg(windows)]
fn extract_icon_from_path(path: &str, size: i32) -> Option<IconPixels> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;
    use windows::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
    use windows::Win32::UI::WindowsAndMessaging::DestroyIcon;

    let path_w = wide(path);
    let mut info = SHFILEINFOW::default();
    let ok = unsafe {
        SHGetFileInfoW(
            PCWSTR(path_w.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(0),
            Some(&mut info),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        )
    };
    if ok == 0 || info.hIcon.is_invalid() {
        return None;
    }
    let rgba = hicon_to_rgba(info.hIcon, size);
    unsafe {
        let _ = DestroyIcon(info.hIcon);
    }
    rgba
}

#[cfg(not(windows))]
fn extract_icon_from_path(_path: &str, _size: i32) -> Option<IconPixels> {
    None
}

#[cfg(windows)]
fn render_hicon_on_bg(
    hicon: windows::Win32::UI::WindowsAndMessaging::HICON,
    size: i32,
    fill_byte: u8,
) -> Option<Vec<u8>> {
    use windows::Win32::Graphics::Gdi::{
        CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, SelectObject, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HGDIOBJ,
    };
    use windows::Win32::UI::WindowsAndMessaging::{DrawIconEx, DI_NORMAL};

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: size,
            biHeight: -size,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };

    let byte_len = (size as usize) * (size as usize) * 4;
    unsafe {
        let hdc = CreateCompatibleDC(None);
        if hdc.is_invalid() {
            return None;
        }
        let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
        let hbmp = match CreateDIBSection(Some(hdc), &bmi, DIB_RGB_COLORS, &mut bits, None, 0) {
            Ok(b) if !b.is_invalid() && !bits.is_null() => b,
            _ => {
                let _ = DeleteDC(hdc);
                return None;
            }
        };
        std::ptr::write_bytes(bits as *mut u8, fill_byte, byte_len);
        let old = SelectObject(hdc, HGDIOBJ(hbmp.0));
        let drawn = DrawIconEx(hdc, 0, 0, hicon, size, size, 0, None, DI_NORMAL).is_ok();
        let data = if drawn {
            Some(std::slice::from_raw_parts(bits as *const u8, byte_len).to_vec())
        } else {
            None
        };
        let _ = SelectObject(hdc, old);
        let _ = DeleteObject(HGDIOBJ(hbmp.0));
        let _ = DeleteDC(hdc);
        data
    }
}

#[cfg(windows)]
fn extract_native_argb_icon(
    hicon: windows::Win32::UI::WindowsAndMessaging::HICON,
) -> Option<IconPixels> {
    use windows::Win32::Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HGDIOBJ,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetIconInfo, ICONINFO};

    unsafe {
        let mut ii = ICONINFO::default();
        if GetIconInfo(hicon, &mut ii).is_err() {
            return None;
        }
        let cleanup = |ii: &ICONINFO| {
            if !ii.hbmColor.is_invalid() {
                let _ = DeleteObject(HGDIOBJ(ii.hbmColor.0));
            }
            if !ii.hbmMask.is_invalid() {
                let _ = DeleteObject(HGDIOBJ(ii.hbmMask.0));
            }
        };

        if ii.hbmColor.is_invalid() {
            cleanup(&ii);
            return None;
        }

        let mut bm = BITMAP::default();
        let got = GetObjectW(
            HGDIOBJ(ii.hbmColor.0),
            std::mem::size_of::<BITMAP>() as i32,
            Some(&mut bm as *mut _ as *mut _),
        );
        if got == 0 || bm.bmWidth <= 0 || bm.bmHeight <= 0 || bm.bmBitsPixel < 32 {
            cleanup(&ii);
            return None;
        }

        let w = bm.bmWidth;
        let h = bm.bmHeight;
        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut bgra = vec![0u8; (w as usize) * (h as usize) * 4];
        let hdc = CreateCompatibleDC(None);
        let lines = if !hdc.is_invalid() {
            let n = GetDIBits(
                hdc,
                ii.hbmColor,
                0,
                h as u32,
                Some(bgra.as_mut_ptr() as *mut _),
                &mut bmi,
                DIB_RGB_COLORS,
            );
            let _ = DeleteDC(hdc);
            n
        } else {
            0
        };
        cleanup(&ii);

        if lines == 0 {
            return None;
        }

        let has_alpha = bgra.chunks_exact(4).any(|px| px[3] != 0);
        if !has_alpha {
            return None;
        }

        let mut rgba = vec![0u8; bgra.len()];
        for (src, dst) in bgra.chunks_exact(4).zip(rgba.chunks_exact_mut(4)) {
            dst[0] = src[2];
            dst[1] = src[1];
            dst[2] = src[0];
            dst[3] = src[3];
        }

        Some(IconPixels::clone_from_slice(&rgba, w as u32, h as u32))
    }
}

#[cfg(windows)]
fn hicon_to_rgba(
    hicon: windows::Win32::UI::WindowsAndMessaging::HICON,
    size: i32,
) -> Option<IconPixels> {
    if let Some(native) = extract_native_argb_icon(hicon) {
        return Some(native);
    }
    let blk = render_hicon_on_bg(hicon, size, 0x00)?;
    let wht = render_hicon_on_bg(hicon, size, 0xFF)?;
    let pixels = (size as usize) * (size as usize);
    let mut rgba = vec![0u8; pixels * 4];
    let mut any_visible = false;

    for i in 0..pixels {
        let o = i * 4;
        let bb = blk[o] as i32;
        let bg = blk[o + 1] as i32;
        let br = blk[o + 2] as i32;

        let wb = wht[o] as i32;
        let wg = wht[o + 1] as i32;
        let wr = wht[o + 2] as i32;

        let diff_sum = (wb - bb).max(0) + (wg - bg).max(0) + (wr - br).max(0);
        let alpha = (255 - (diff_sum + 1) / 3).clamp(0, 255);
        if alpha == 0 {
            continue;
        }
        any_visible = true;
        let r = ((br * 255 + alpha / 2) / alpha).clamp(0, 255) as u8;
        let g = ((bg * 255 + alpha / 2) / alpha).clamp(0, 255) as u8;
        let b = ((bb * 255 + alpha / 2) / alpha).clamp(0, 255) as u8;
        rgba[o] = r;
        rgba[o + 1] = g;
        rgba[o + 2] = b;
        rgba[o + 3] = alpha as u8;
    }

    if !any_visible {
        return None;
    }

    Some(IconPixels::clone_from_slice(&rgba, size as u32, size as u32))
}
