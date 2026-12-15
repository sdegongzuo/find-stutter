use slint::{Rgb8Pixel, SharedPixelBuffer};

use crate::analytics::{ResourceData, ResourcePoint, ResourceView, TrendPoint};
use crate::compare::ChartSeries;

pub(crate) struct Canvas {
    w: i32,
    h: i32,
    bgra: Vec<u8>,
}

impl Canvas {
    fn new(w: u32, h: u32, bg: [u8; 3]) -> Self {
        let w = w.max(1) as i32;
        let h = h.max(1) as i32;
        let len = (w as usize) * (h as usize) * 4;
        let mut bgra = vec![0u8; len];
        for px in bgra.chunks_exact_mut(4) {
            px[0] = bg[2];
            px[1] = bg[1];
            px[2] = bg[0];
            px[3] = 255;
        }
        Self { w, h, bgra }
    }

    #[inline]
    fn blend_px(&mut self, x: i32, y: i32, rgb: [u8; 3], alpha: f32) {
        if x < 0 || y < 0 || x >= self.w || y >= self.h || alpha <= 0.0 {
            return;
        }
        let a = (alpha.clamp(0.0, 1.0) * 255.0) as u32;
        if a == 0 {
            return;
        }
        let idx = ((y as usize) * (self.w as usize) + (x as usize)) * 4;
        let inv = 255 - a;
        self.bgra[idx] = (((rgb[2] as u32) * a + (self.bgra[idx] as u32) * inv) / 255) as u8;
        self.bgra[idx + 1] =
            (((rgb[1] as u32) * a + (self.bgra[idx + 1] as u32) * inv) / 255) as u8;
        self.bgra[idx + 2] =
            (((rgb[0] as u32) * a + (self.bgra[idx + 2] as u32) * inv) / 255) as u8;
    }

    fn fill_rect(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, rgb: [u8; 3], alpha: f32) {
        let lx = x0.min(x1).max(0);
        let rx = x0.max(x1).min(self.w);
        let ty = y0.min(y1).max(0);
        let by = y0.max(y1).min(self.h);
        for y in ty..by {
            for x in lx..rx {
                self.blend_px(x, y, rgb, alpha);
            }
        }
    }

    fn hline(&mut self, x0: i32, x1: i32, y: i32, rgb: [u8; 3], alpha: f32) {
        if y < 0 || y >= self.h {
            return;
        }
        for x in x0.min(x1).max(0)..=x0.max(x1).min(self.w - 1) {
            self.blend_px(x, y, rgb, alpha);
        }
    }

    fn vline(&mut self, x: i32, y0: i32, y1: i32, rgb: [u8; 3], alpha: f32) {
        if x < 0 || x >= self.w {
            return;
        }
        for y in y0.min(y1).max(0)..=y0.max(y1).min(self.h - 1) {
            self.blend_px(x, y, rgb, alpha);
        }
    }

    fn draw_segment(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, rgb: [u8; 3], width: f32) {
        let half = (width * 0.5).max(0.5);
        let pad = half + 1.0;
        let min_x = (x0.min(x1) - pad).floor().max(0.0) as i32;
        let max_x = (x0.max(x1) + pad).ceil().min((self.w - 1) as f32) as i32;
        let min_y = (y0.min(y1) - pad).floor().max(0.0) as i32;
        let max_y = (y0.max(y1) + pad).ceil().min((self.h - 1) as f32) as i32;

        let dx = x1 - x0;
        let dy = y1 - y0;
        let len_sq = dx * dx + dy * dy;

        for py in min_y..=max_y {
            let fy = py as f32 + 0.5;
            for px in min_x..=max_x {
                let fx = px as f32 + 0.5;
                let t = if len_sq > 1e-6 {
                    (((fx - x0) * dx + (fy - y0) * dy) / len_sq).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let cx = x0 + t * dx;
                let cy = y0 + t * dy;
                let dist = ((fx - cx) * (fx - cx) + (fy - cy) * (fy - cy)).sqrt();
                let cov = (half + 0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_px(px, py, rgb, cov);
                }
            }
        }
    }

    fn draw_polyline(&mut self, pts: &[(f32, f32)], rgb: [u8; 3], width: f32) {
        if pts.len() == 1 {
            let (x, y) = pts[0];
            self.draw_segment(x, y, x, y, rgb, width + 1.5);
            return;
        }
        for pair in pts.windows(2) {
            self.draw_segment(pair[0].0, pair[0].1, pair[1].0, pair[1].1, rgb, width);
        }
    }

    fn fill_band(&mut self, upper: &[(f32, f32)], lower: &[(f32, f32)], rgb: [u8; 3], alpha: f32) {
        if upper.len() < 2 || upper.len() != lower.len() {
            return;
        }
        for i in 0..upper.len() - 1 {
            let (ux0, uy0) = upper[i];
            let (ux1, uy1) = upper[i + 1];
            let (_, ly0) = lower[i];
            let (_, ly1) = lower[i + 1];
            let x_start = ux0.min(ux1).round().max(0.0) as i32;
            let x_end = ux0.max(ux1).round().min((self.w - 1) as f32) as i32;
            let span = (ux1 - ux0).abs();
            for x in x_start..=x_end {
                let t = if span > 1e-4 {
                    ((x as f32 - ux0) / (ux1 - ux0)).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let top = (uy0 + t * (uy1 - uy0)).min(ly0 + t * (ly1 - ly0));
                let bot = (uy0 + t * (uy1 - uy0)).max(ly0 + t * (ly1 - ly0));
                let y0 = top.round().max(0.0) as i32;
                let y1 = bot.round().min((self.h - 1) as f32) as i32;
                for y in y0..=y1 {
                    self.blend_px(x, y, rgb, alpha);
                }
            }
        }
    }

    fn finish_with_labels(self, labels: &[TextItem]) -> SharedPixelBuffer<Rgb8Pixel> {
        let mut bgra = self.bgra;
        draw_labels_into_bgra(&mut bgra, self.w, self.h, labels);
        let mut out = SharedPixelBuffer::<Rgb8Pixel>::new(self.w as u32, self.h as u32);
        let dst = out.make_mut_bytes();
        for (s, d) in bgra.chunks_exact(4).zip(dst.chunks_exact_mut(3)) {
            d[0] = s[2];
            d[1] = s[1];
            d[2] = s[0];
        }
        out
    }
}

#[derive(Clone, Copy)]
enum TextAlign {
    Left,
    Center,
    Right,
}

struct TextItem {
    x: i32,
    y: i32,
    font_px: i32,
    color: [u8; 3],
    align: TextAlign,
    text: String,
}

#[cfg(windows)]
fn draw_labels_into_bgra(bgra: &mut [u8], w: i32, h: i32, labels: &[TextItem]) {
    use windows::core::w;
    use windows::Win32::Foundation::{COLORREF, SIZE};
    use windows::Win32::Graphics::Gdi::{
        CreateCompatibleDC, CreateDIBSection, CreateFontW, DeleteDC, DeleteObject,
        GetTextExtentPoint32W, SelectObject, SetBkMode, SetTextColor, TextOutW,
        ANTIALIASED_QUALITY, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CLIP_DEFAULT_PRECIS,
        DEFAULT_CHARSET, DEFAULT_PITCH, DIB_RGB_COLORS, FF_SWISS, FW_NORMAL, HGDIOBJ,
        OUT_DEFAULT_PRECIS, TRANSPARENT,
    };

    if labels.is_empty() || w <= 0 || h <= 0 {
        return;
    }

    let bmi = BITMAPINFO {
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

    unsafe {
        let hdc = CreateCompatibleDC(None);
        if hdc.is_invalid() {
            return;
        }
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        let Ok(hbmp) = CreateDIBSection(Some(hdc), &bmi, DIB_RGB_COLORS, &mut bits, None, 0) else {
            let _ = DeleteDC(hdc);
            return;
        };
        if hbmp.is_invalid() || bits.is_null() {
            if !hbmp.is_invalid() {
                let _ = DeleteObject(HGDIOBJ(hbmp.0));
            }
            let _ = DeleteDC(hdc);
            return;
        }

        std::ptr::copy_nonoverlapping(bgra.as_ptr(), bits as *mut u8, bgra.len());
        let old_bmp = SelectObject(hdc, HGDIOBJ(hbmp.0));
        let _ = SetBkMode(hdc, TRANSPARENT);

        let mut cur_font_px = -1i32;
        let mut cur_font = HGDIOBJ::default();
        let mut old_font = HGDIOBJ::default();

        for item in labels {
            if item.text.is_empty() {
                continue;
            }
            let px = item.font_px.max(8);
            if px != cur_font_px {
                let hf = CreateFontW(
                    -px,
                    0,
                    0,
                    0,
                    FW_NORMAL.0 as i32,
                    0,
                    0,
                    0,
                    DEFAULT_CHARSET,
                    OUT_DEFAULT_PRECIS,
                    CLIP_DEFAULT_PRECIS,
                    ANTIALIASED_QUALITY,
                    (DEFAULT_PITCH.0 | FF_SWISS.0) as u32,
                    w!("Segoe UI"),
                );
                if !hf.is_invalid() {
                    let prev = SelectObject(hdc, HGDIOBJ(hf.0));
                    if cur_font_px < 0 {
                        old_font = prev;
                    } else if !cur_font.is_invalid() {
                        let _ = DeleteObject(cur_font);
                    }
                    cur_font = HGDIOBJ(hf.0);
                    cur_font_px = px;
                }
            }
            let color_ref = COLORREF(
                (item.color[0] as u32)
                    | ((item.color[1] as u32) << 8)
                    | ((item.color[2] as u32) << 16),
            );
            let _ = SetTextColor(hdc, color_ref);
            let wide: Vec<u16> = item.text.encode_utf16().collect();
            let mut sz = SIZE::default();
            let _ = GetTextExtentPoint32W(hdc, &wide, &mut sz);
            let draw_x = match item.align {
                TextAlign::Left => item.x,
                TextAlign::Center => item.x - sz.cx / 2,
                TextAlign::Right => item.x - sz.cx,
            };
            let draw_y = item.y - sz.cy / 2;
            let _ = TextOutW(hdc, draw_x, draw_y, &wide);
        }

        if cur_font_px >= 0 {
            let _ = SelectObject(hdc, old_font);
            if !cur_font.is_invalid() {
                let _ = DeleteObject(cur_font);
            }
        }

        std::ptr::copy_nonoverlapping(bits as *const u8, bgra.as_mut_ptr(), bgra.len());
        let _ = SelectObject(hdc, old_bmp);
        let _ = DeleteObject(HGDIOBJ(hbmp.0));
        let _ = DeleteDC(hdc);
    }
}

#[cfg(not(windows))]
fn draw_labels_into_bgra(_bgra: &mut [u8], _w: i32, _h: i32, _labels: &[TextItem]) {}

pub(crate) fn render_compare_series_chart(
    series: &[ChartSeries],
    width: u32,
    height: u32,
    window_secs: u64,
    y_bytes: bool,
    scale: u32,
) -> Option<SharedPixelBuffer<Rgb8Pixel>> {
    if series.iter().all(|s| s.points.is_empty()) {
        return None;
    }
    let width = width.max(1);
    let height = height.max(1);
    let s = scale.clamp(1, 3) as i32;
    let mut canvas = Canvas::new(width, height, [0xff, 0xff, 0xff]);

    let left = 48 * s;
    let right = (width as i32 - 10 * s).max(left + 10);
    let top_y = 8 * s;
    let bot_y = (height as i32 - 18 * s).max(top_y + 10);
    let plot_w = (right - left) as f64;
    let plot_h = (bot_y - top_y) as f64;

    let max_y = series
        .iter()
        .flat_map(|sr| sr.points.iter().map(|p| p.1))
        .fold(0.0, f64::max);
    let y_top = if max_y <= 0.0 { 1.0 } else { max_y * 1.15 };
    let span = window_secs.max(1) as f64;
    let font_px = 11 * s;
    let mut labels = Vec::with_capacity(8);

    for step in 0..=2 {
        let frac = step as f64 / 2.0;
        let py = (bot_y as f64 - frac * plot_h).round() as i32;
        let val = frac * y_top;
        if step > 0 {
            canvas.hline(left, right, py, [0xe5, 0xe9, 0xf0], 1.0);
        }
        let text = if y_bytes {
            fmt_bytes(val)
        } else if y_top < 10.0 && val > 0.0 {
            format!("{val:.1}")
        } else {
            format!("{val:.0}")
        };
        labels.push(TextItem {
            x: left - 5 * s,
            y: py,
            font_px,
            color: [0x66, 0x70, 0x85],
            align: TextAlign::Right,
            text,
        });
    }

    canvas.vline(left, top_y, bot_y, [0x98, 0xa2, 0xb3], 1.0);
    canvas.hline(left, right, bot_y, [0x98, 0xa2, 0xb3], 1.0);

    for step in 0..=3 {
        let frac = step as f64 / 3.0;
        let px = (left as f64 + frac * plot_w).round() as i32;
        canvas.vline(px, bot_y, bot_y + 3 * s, [0x98, 0xa2, 0xb3], 1.0);
        let secs = ((1.0 - frac) * span).round();
        let text = if secs <= 0.0 {
            "now".to_string()
        } else if secs >= 60.0 && (secs as u64) % 60 == 0 {
            format!("-{}m", (secs / 60.0).round() as u64)
        } else if secs >= 90.0 {
            format!("-{}m", (secs / 60.0).round() as u64)
        } else {
            format!("-{secs:.0}s")
        };
        let align = if step == 0 {
            TextAlign::Left
        } else if step == 3 {
            TextAlign::Right
        } else {
            TextAlign::Center
        };
        labels.push(TextItem {
            x: px,
            y: bot_y + 10 * s,
            font_px,
            color: [0x66, 0x70, 0x85],
            align,
            text,
        });
    }

    let map_pt = |(x, y): (f64, f64)| -> (f32, f32) {
        let nx = ((x + span) / span).clamp(0.0, 1.0);
        let ny = (y / y_top).clamp(0.0, 1.0);
        (
            (left as f64 + nx * plot_w) as f32,
            (bot_y as f64 - ny * plot_h) as f32,
        )
    };

    for sr in series {
        if sr.points.is_empty() {
            continue;
        }
        let pts: Vec<(f32, f32)> = sr.points.iter().copied().map(map_pt).collect();
        let stroke = (sr.stroke_width.max(1) as f32) * (s as f32);
        canvas.draw_polyline(&pts, sr.color, stroke);
    }

    Some(canvas.finish_with_labels(&labels))
}

pub(crate) fn render_trend_chart<F>(trend: &[TrendPoint], w: u32, h: u32, on_done: F)
where
    F: FnOnce(Option<SharedPixelBuffer<Rgb8Pixel>>) + Send + 'static,
{
    if trend.is_empty() {
        on_done(None);
        return;
    }

    let width = w.max(1);
    let height = h.max(1);
    let mut canvas = Canvas::new(width, height, [0xff, 0xff, 0xff]);

    let left = 46i32;
    let right = (width as i32 - 12).max(left + 10);
    let top_y = 12i32;
    let bot_y = (height as i32 - 30).max(top_y + 10);
    let plot_w = (right - left) as f64;
    let plot_h = (bot_y - top_y) as f64;

    let n = trend.len();
    let max_count = trend
        .iter()
        .map(|p| p.count as f64)
        .fold(0.0, f64::max)
        .max(1.0)
        * 1.1;

    let y_steps = (max_count.ceil() as usize).clamp(2, 5);
    let mut labels = Vec::new();
    for i in 0..=y_steps {
        let frac = i as f64 / y_steps as f64;
        let py = (bot_y as f64 - frac * plot_h).round() as i32;
        if i > 0 {
            canvas.hline(left, right, py, [0xee, 0xf1, 0xf5], 1.0);
        }
        labels.push(TextItem {
            x: left - 6,
            y: py,
            font_px: 12,
            color: [0x66, 0x70, 0x85],
            align: TextAlign::Right,
            text: format!("{:.0}", frac * max_count),
        });
    }

    canvas.vline(left, top_y, bot_y, [0x98, 0xa2, 0xb3], 1.0);
    canvas.hline(left, right, bot_y, [0x98, 0xa2, 0xb3], 1.0);

    let x_step = (n / 7).max(1);
    for (i, p) in trend.iter().enumerate() {
        let x0 = left as f64 + (i as f64 / n as f64) * plot_w;
        let x1 = left as f64 + ((i as f64 + 0.7) / n as f64) * plot_w;
        let y_of = |v: f64| (bot_y as f64 - (v / max_count).clamp(0.0, 1.0) * plot_h).round() as i32;

        let y0 = bot_y;
        let ym = y_of(p.minor_count as f64);
        let yj = y_of((p.minor_count + p.major_count) as f64);
        let yc = y_of((p.minor_count + p.major_count + p.critical_count) as f64);

        let ix0 = x0.round() as i32;
        let ix1 = (x1.round() as i32).max(ix0 + 2);
        if p.minor_count > 0 {
            canvas.fill_rect(ix0, ym, ix1, y0, [0x9e, 0xc9, 0xe8], 1.0);
        }
        if p.major_count > 0 {
            canvas.fill_rect(ix0, yj, ix1, ym, [0xf0, 0xa8, 0x30], 1.0);
        }
        if p.critical_count > 0 {
            canvas.fill_rect(ix0, yc, ix1, yj, [0xc4, 0x4c, 0x4c], 1.0);
        }

        if i % x_step == 0 {
            labels.push(TextItem {
                x: (ix0 + ix1) / 2,
                y: bot_y + 14,
                font_px: 11,
                color: [0x66, 0x70, 0x85],
                align: TextAlign::Center,
                text: short_label(&p.bucket),
            });
        }
    }

    on_done(Some(canvas.finish_with_labels(&labels)));
}

fn short_label(bucket: &str) -> String {
    let parts: Vec<&str> = bucket.split(' ').collect();
    match parts.as_slice() {
        [date] => {
            let d: Vec<&str> = date.split('-').collect();
            if d.len() == 3 {
                format!("{}-{}", d[1], d[2])
            } else {
                date.to_string()
            }
        }
        [_, hm] => hm.to_string(),
        _ => bucket.to_string(),
    }
}

pub(crate) fn render_resource_chart<F>(
    data: &ResourceData,
    w: u32,
    h: u32,
    view: &ResourceView,
    on_done: F,
) where
    F: FnOnce(Option<SharedPixelBuffer<Rgb8Pixel>>) + Send + 'static,
{
    if data.points.is_empty() {
        on_done(None);
        return;
    }

    let width = w.max(1);
    let height = h.max(1);
    let mut canvas = Canvas::new(width, height, [0xff, 0xff, 0xff]);

    let left = 46i32;
    let right = (width as i32 - 64).max(left + 20);
    let top_y = 12i32;
    let bot_y = (height as i32 - 28).max(top_y + 20);
    let plot_w = (right - left) as f64;
    let plot_h = (bot_y - top_y) as f64;

    let bucket_count: f64 =
        (((data.span_secs + data.bucket_secs - 1) / data.bucket_secs).max(1) as f64) + 1.0;
    let max_disk = data.max_disk();
    let has_gpu = view.gpu && data.points.iter().any(|p| p.gpu_avg_pct.is_some());

    let mut labels = Vec::new();
    for step in 0..=4 {
        let frac = step as f64 / 4.0;
        let py = (bot_y as f64 - frac * plot_h).round() as i32;
        if step > 0 {
            canvas.hline(left, right, py, [0xee, 0xf1, 0xf5], 1.0);
        }
        labels.push(TextItem {
            x: left - 6,
            y: py,
            font_px: 11,
            color: [0x66, 0x70, 0x85],
            align: TextAlign::Right,
            text: format!("{:.0}%", frac * 100.0),
        });
        labels.push(TextItem {
            x: right + 6,
            y: py,
            font_px: 11,
            color: [0x66, 0x70, 0x85],
            align: TextAlign::Left,
            text: fmt_bytes(frac * max_disk),
        });
    }

    canvas.vline(left, top_y, bot_y, [0x98, 0xa2, 0xb3], 1.0);
    canvas.vline(right, top_y, bot_y, [0xd0, 0xd7, 0xe2], 1.0);
    canvas.hline(left, right, bot_y, [0x98, 0xa2, 0xb3], 1.0);

    for step in 0..=6 {
        let frac = step as f64 / 6.0;
        let px = (left as f64 + frac * plot_w).round() as i32;
        let idx = (frac * bucket_count).round() as i64;
        labels.push(TextItem {
            x: px,
            y: bot_y + 13,
            font_px: 11,
            color: [0x66, 0x70, 0x85],
            align: TextAlign::Center,
            text: data.x_label(idx),
        });
    }

    let map_xy = |bx: f64, pct: f64| -> (f32, f32) {
        let nx = (bx / bucket_count).clamp(0.0, 1.0);
        let ny = (pct / 100.0).clamp(0.0, 1.0);
        (
            (left as f64 + nx * plot_w) as f32,
            (bot_y as f64 - ny * plot_h) as f32,
        )
    };

    for ex in &data.event_bucket_indices {
        let (px, _) = map_xy(*ex as f64, 0.0);
        canvas.vline(px.round() as i32, top_y, bot_y, [0xe0, 0xa0, 0xa0], 0.9);
    }

    let draw_metric = |canvas: &mut Canvas,
                       color: [u8; 3],
                       min_f: &dyn Fn(&ResourcePoint) -> f64,
                       max_f: &dyn Fn(&ResourcePoint) -> f64,
                       avg_f: &dyn Fn(&ResourcePoint) -> f64| {
        let upper: Vec<(f32, f32)> = data
            .points
            .iter()
            .map(|p| map_xy(p.bucket_index as f64, max_f(p)))
            .collect();
        let lower: Vec<(f32, f32)> = data
            .points
            .iter()
            .map(|p| map_xy(p.bucket_index as f64, min_f(p)))
            .collect();
        let line: Vec<(f32, f32)> = data
            .points
            .iter()
            .map(|p| map_xy(p.bucket_index as f64, avg_f(p)))
            .collect();
        canvas.fill_band(&upper, &lower, color, 0.15);
        canvas.draw_polyline(&line, color, 1.6);
    };

    if view.cpu {
        draw_metric(
            &mut canvas,
            [0xc4, 0x4c, 0x4c],
            &|p| p.cpu_min_pct as f64,
            &|p| p.cpu_max_pct as f64,
            &|p| p.cpu_avg_pct as f64,
        );
    }
    if view.mem {
        draw_metric(
            &mut canvas,
            [0x4c, 0x9a, 0xc4],
            &|p| p.mem_min_pct as f64,
            &|p| p.mem_max_pct as f64,
            &|p| p.mem_avg_pct as f64,
        );
    }
    if has_gpu {
        let pts: Vec<(f32, f32)> = data
            .points
            .iter()
            .filter_map(|p| p.gpu_avg_pct.map(|g| map_xy(p.bucket_index as f64, g as f64)))
            .collect();
        canvas.draw_polyline(&pts, [0xe0, 0xa8, 0x30], 1.6);
    }

    let denom = if view.log_disk {
        (max_disk + 1.0).log10().max(f64::MIN_POSITIVE)
    } else {
        1.0
    };
    let norm = |b: f64| {
        if view.log_disk {
            ((b + 1.0).log10() / denom * 100.0).clamp(0.0, 100.0)
        } else {
            (b / max_disk.max(1.0) * 100.0).clamp(0.0, 100.0)
        }
    };

    if view.disk_read {
        draw_metric(
            &mut canvas,
            [0x6a, 0xb1, 0x4c],
            &|p| norm(p.disk_read_min_bps),
            &|p| norm(p.disk_read_max_bps),
            &|p| norm(p.disk_read_avg_bps),
        );
    }
    if view.disk_write {
        draw_metric(
            &mut canvas,
            [0xb0, 0x7c, 0xc4],
            &|p| norm(p.disk_write_min_bps),
            &|p| norm(p.disk_write_max_bps),
            &|p| norm(p.disk_write_avg_bps),
        );
    }

    let mut legend: Vec<([u8; 3], &str)> = Vec::new();
    if view.cpu {
        legend.push(([0xc4, 0x4c, 0x4c], "CPU%"));
    }
    if view.mem {
        legend.push(([0x4c, 0x9a, 0xc4], "Mem%"));
    }
    if view.disk_read {
        legend.push(([0x6a, 0xb1, 0x4c], "Disk R"));
    }
    if view.disk_write {
        legend.push(([0xb0, 0x7c, 0xc4], "Disk W"));
    }
    if has_gpu {
        legend.push(([0xe0, 0xa8, 0x30], "GPU%"));
    }
    legend.push(([0xe0, 0xa0, 0xa0], "Stutter"));

    let lx = (right - 72).max(left + 8);
    let mut ly = top_y + 4;
    for (c, t) in legend {
        canvas.fill_rect(lx, ly, lx + 10, ly + 10, c, 1.0);
        labels.push(TextItem {
            x: lx + 14,
            y: ly + 5,
            font_px: 11,
            color: [0x26, 0x31, 0x40],
            align: TextAlign::Left,
            text: t.to_string(),
        });
        ly += 15;
    }

    on_done(Some(canvas.finish_with_labels(&labels)));
}

pub(crate) fn render_history_line(
    values: &[Option<f64>],
    w: u32,
    h: u32,
    rgb: [u8; 3],
    label: &str,
) -> SharedPixelBuffer<Rgb8Pixel> {
    let mut canvas = Canvas::new(w, h, [0xff, 0xff, 0xff]);
    let left = 52;
    let right = (w as i32 - 8).max(left + 10);
    let top = 18;
    let bot = (h as i32 - 16).max(top + 10);
    canvas.hline(left, right, bot, [0x98, 0xa2, 0xb3], 1.0);
    canvas.vline(left, top, bot, [0xe5, 0xe9, 0xf0], 1.0);
    let known: Vec<f64> = values.iter().copied().flatten().collect();
    let mut labels = Vec::new();
    let caption = if values.iter().any(|v| v.is_none()) {
        format!("{label} · 有中断")
    } else if known.len() == 1 {
        format!("{label} · 1 个点")
    } else {
        label.to_string()
    };
    labels.push(TextItem {
        x: right,
        y: 10,
        font_px: 11,
        color: [0x47, 0x54, 0x67],
        align: TextAlign::Right,
        text: caption,
    });
    if !known.is_empty() {
        let min = known.iter().cloned().fold(f64::INFINITY, f64::min);
        let max = known.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let flat = (max - min).abs() < f64::EPSILON;
        let span = if flat { 1.0 } else { max - min };
        labels.push(TextItem {
            x: 4,
            y: top + 4,
            font_px: 11,
            color: [0x47, 0x54, 0x67],
            align: TextAlign::Left,
            text: fmt_axis(max),
        });
        if !flat {
            labels.push(TextItem {
                x: 4,
                y: bot - 2,
                font_px: 11,
                color: [0x47, 0x54, 0x67],
                align: TextAlign::Left,
                text: fmt_axis(min),
            });
        }
        let n = (values.len().saturating_sub(1)).max(1) as f32;
        let mut seg: Vec<(f32, f32, f64)> = Vec::new();
        let flush = |canvas: &mut Canvas, labels: &mut Vec<TextItem>, seg: &mut Vec<(f32, f32, f64)>| {
            if seg.len() >= 2 {
                let pts: Vec<(f32, f32)> = seg.iter().map(|(x, y, _)| (*x, *y)).collect();
                canvas.draw_polyline(&pts, rgb, 1.6);
            } else if let Some((x, y, value)) = seg.first().copied() {
                canvas.draw_polyline(&[(x, y)], rgb, 4.0);
                labels.push(TextItem {
                    x: (x as i32 + 8).min(right - 4),
                    y: (y as i32).clamp(top + 10, bot - 6),
                    font_px: 12,
                    color: rgb,
                    align: TextAlign::Left,
                    text: fmt_axis(value),
                });
            }
            seg.clear();
        };
        for (i, value) in values.iter().enumerate() {
            let Some(value) = value else {
                flush(&mut canvas, &mut labels, &mut seg);
                continue;
            };
            let x = if values.len() == 1 {
                (left + right) as f32 / 2.0
            } else {
                left as f32 + (i as f32 / n) * (right - left) as f32
            };
            let y = if flat {
                (top + bot) as f32 / 2.0
            } else {
                bot as f32 - ((value - min) / span) as f32 * (bot - top) as f32
            };
            seg.push((x, y, *value));
        }
        flush(&mut canvas, &mut labels, &mut seg);
    }
    canvas.finish_with_labels(&labels)
}

fn fmt_axis(v: f64) -> String {
    let sign = if v < 0.0 { "-" } else { "" };
    let v = v.abs();
    if v >= 1_000_000_000.0 {
        format!("{sign}{:.1}G", v / 1_000_000_000.0)
    } else if v >= 1_000_000.0 {
        format!("{sign}{:.1}M", v / 1_000_000.0)
    } else if v >= 10_000.0 {
        format!("{sign}{:.1}K", v / 1_000.0)
    } else if v.fract() < 0.05 {
        format!("{sign}{:.0}", v)
    } else {
        format!("{sign}{:.1}", v)
    }
}

pub(crate) fn fmt_bytes(b: f64) -> String {
    if b >= 1e9 {
        format!("{:.1}G", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1}M", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.1}K", b / 1e3)
    } else {
        format!("{:.0}", b)
    }
}
