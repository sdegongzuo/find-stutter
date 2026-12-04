use slint::{Rgba8Pixel, SharedPixelBuffer};

use crate::analytics::{ResourceData, ResourcePoint, ResourceView, TrendPoint};


fn rgb_to_rgba8(rgb: &[u8], w: u32, h: u32) -> SharedPixelBuffer<Rgba8Pixel> {
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(w, h);
    {
        let slice = buffer.make_mut_slice();
        for i in 0..(w * h) as usize {
            slice[i] = Rgba8Pixel {
                r: rgb[i * 3],
                g: rgb[i * 3 + 1],
                b: rgb[i * 3 + 2],
                a: 0xFF,
            };
        }
    }
    buffer
}


pub(crate) fn render_trend_chart<F>(trend: &[TrendPoint], w: u32, h: u32, on_done: F)
where
    F: FnOnce(Option<SharedPixelBuffer<Rgba8Pixel>>) + Send + 'static,
{

    if trend.is_empty() {
        on_done(None);
        return;
    }

    let width = w.max(1);
    let height = h.max(1);


    let mut rgb: Vec<u8> = vec![0xFF; (width * height * 3) as usize];

    {
        use plotters::prelude::*;
        let root = BitMapBackend::with_buffer(&mut rgb, (width, height)).into_drawing_area();
        root.fill(&WHITE).ok();

        let n = trend.len();
        let max_count = trend
            .iter()
            .map(|p| p.count as f64)
            .fold(0.0, f64::max)
            .max(1.0);

        let mut chart = ChartBuilder::on(&root)
            .margin(8)
            .x_label_area_size(38)
            .y_label_area_size(46)
            .build_cartesian_2d(0f64..n as f64, 0f64..(max_count * 1.1))
            .unwrap();

        chart
            .configure_mesh()
            .disable_x_mesh()
            .max_light_lines(0)
            .y_labels((max_count as usize + 1).min(6))
            .x_labels(n.min(8))
            .x_label_formatter(&|x| {
                let i = x.round() as usize;
                trend
                    .get(i)
                    .map(|p| short_label(&p.bucket))
                    .unwrap_or_default()
                    .to_string()
            })
            .y_label_formatter(&|y| format!("{:.0}", y))
            .draw()
            .ok();


        for (i, p) in trend.iter().enumerate() {
            let x0 = i as f64;
            let x1 = x0 + 0.7;
            let y_minor = p.minor_count as f64;
            let y_major = y_minor + p.major_count as f64;
            let y_crit = y_major + p.critical_count as f64;

            let _ = chart.draw_series(std::iter::once(Rectangle::new(
                [(x0, 0.0), (x1, y_minor)],
                RGBColor(0x9e, 0xc9, 0xe8).filled(),
            )));
            let _ = chart.draw_series(std::iter::once(Rectangle::new(
                [(x0, y_minor), (x1, y_major)],
                RGBColor(0xf0, 0xa8, 0x30).filled(),
            )));
            let _ = chart.draw_series(std::iter::once(Rectangle::new(
                [(x0, y_major), (x1, y_crit)],
                RGBColor(0xc4, 0x4c, 0x4c).filled(),
            )));
        }

        root.present().ok();
    }


    let buffer = rgb_to_rgba8(&rgb, width, height);

    on_done(Some(buffer));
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
    F: FnOnce(Option<SharedPixelBuffer<Rgba8Pixel>>) + Send + 'static,
{
    if data.points.is_empty() {
        on_done(None);
        return;
    }

    let width = w.max(1);
    let height = h.max(1);
    let mut rgb: Vec<u8> = vec![0xFF; (width * height * 3) as usize];

    {
        use plotters::prelude::*;
        let root = BitMapBackend::with_buffer(&mut rgb, (width, height)).into_drawing_area();
        root.fill(&WHITE).ok();


        let bucket_count: f64 =
            (((data.span_secs + data.bucket_secs - 1) / data.bucket_secs) as f64) + 1.0;
        let max_disk = data.max_disk();
        let has_gpu = view.gpu && data.points.iter().any(|p| p.gpu_avg_pct.is_some());


        let mut chart = ChartBuilder::on(&root)
            .margin(8)
            .x_label_area_size(34)
            .y_label_area_size(44)
            .right_y_label_area_size(64)
            .build_cartesian_2d(0f64..bucket_count, 0f64..100f64)
            .unwrap()
            .set_secondary_coord(0f64..bucket_count, 0f64..100f64);

        chart
            .configure_mesh()
            .disable_x_mesh()
            .x_labels(8)
            .x_label_formatter(&|x| data.x_label(*x as i64))
            .y_desc("CPU / Mem %")
            .y_label_formatter(&|y| format!("{:.0}", y))
            .draw()
            .ok();

        chart
            .configure_secondary_axes()
            .y_desc("Disk B/s")
            .y_label_formatter(&|v| fmt_bytes(*v / 100.0 * max_disk))
            .draw()
            .ok();


        for ex in &data.event_bucket_indices {
            let x = *ex as f64;
            chart
                .draw_series(std::iter::once(PathElement::new(
                    [(x, 0.0), (x, 100.0)],
                    RGBColor(0xe0, 0xa0, 0xa0),
                )))
                .ok();
        }


        if view.cpu {
            chart
                .draw_series(std::iter::once(Polygon::new(
                    band_polygon(&data.points, |p| p.cpu_min_pct as f64, |p| p.cpu_max_pct as f64),
                    RGBColor(0xc4, 0x4c, 0x4c).mix(0.15).filled(),
                )))
                .ok();

            chart
                .draw_series(LineSeries::new(
                    data.points.iter().map(|p| (p.bucket_index as f64, p.cpu_avg_pct as f64)),
                    RGBColor(0xc4, 0x4c, 0x4c),
                ))
                .ok();
        }
        if view.mem {
            chart
                .draw_series(std::iter::once(Polygon::new(
                    band_polygon(&data.points, |p| p.mem_min_pct as f64, |p| p.mem_max_pct as f64),
                    RGBColor(0x4c, 0x9a, 0xc4).mix(0.15).filled(),
                )))
                .ok();

            chart
                .draw_series(LineSeries::new(
                    data.points.iter().map(|p| (p.bucket_index as f64, p.mem_avg_pct as f64)),
                    RGBColor(0x4c, 0x9a, 0xc4),
                ))
                .ok();
        }

        if has_gpu {
            chart
                .draw_series(LineSeries::new(
                    data.points
                        .iter()
                        .filter_map(|p| p.gpu_avg_pct.map(|g| (p.bucket_index as f64, g as f64))),
                    RGBColor(0xe0, 0xa8, 0x30),
                ))
                .ok();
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
                (b / max_disk * 100.0).clamp(0.0, 100.0)
            }
        };
        if view.disk_read {
            chart
                .draw_series(std::iter::once(Polygon::new(
                    band_polygon(
                        &data.points,
                        |p| norm(p.disk_read_min_bps),
                        |p| norm(p.disk_read_max_bps),
                    ),
                    RGBColor(0x6a, 0xb1, 0x4c).mix(0.15).filled(),
                )))
                .ok();
            chart
                .draw_series(LineSeries::new(
                    data.points.iter().map(|p| (p.bucket_index as f64, norm(p.disk_read_avg_bps))),
                    RGBColor(0x6a, 0xb1, 0x4c),
                ))
                .ok();
        }
        if view.disk_write {
            chart
                .draw_series(std::iter::once(Polygon::new(
                    band_polygon(
                        &data.points,
                        |p| norm(p.disk_write_min_bps),
                        |p| norm(p.disk_write_max_bps),
                    ),
                    RGBColor(0xb0, 0x7c, 0xc4).mix(0.15).filled(),
                )))
                .ok();
            chart
                .draw_series(LineSeries::new(
                    data.points.iter().map(|p| (p.bucket_index as f64, norm(p.disk_write_avg_bps))),
                    RGBColor(0xb0, 0x7c, 0xc4),
                ))
                .ok();
        }


        let mut legend: Vec<(RGBColor, &str)> = Vec::new();
        if view.cpu {
            legend.push((RGBColor(0xc4, 0x4c, 0x4c), "CPU%"));
        }
        if view.mem {
            legend.push((RGBColor(0x4c, 0x9a, 0xc4), "Mem%"));
        }
        if view.disk_read {
            legend.push((RGBColor(0x6a, 0xb1, 0x4c), "Disk R"));
        }
        if view.disk_write {
            legend.push((RGBColor(0xb0, 0x7c, 0xc4), "Disk W"));
        }
        if has_gpu {
            legend.push((RGBColor(0xe0, 0xa8, 0x30), "GPU%"));
        }
        legend.push((RGBColor(0xe0, 0xa0, 0xa0), "Stutter"));
        let lx = (width as i32) - 150;
        let mut ly = 6i32;
        for (c, t) in legend {
            root.draw(&Rectangle::new([(lx, ly), (lx + 10, ly + 10)], c.filled()))
                .ok();
            root.draw_text(
                t,
                &("sans-serif", 12).into_text_style(&root).color(&BLACK),
                (lx + 14, ly),
            )
            .ok();
            ly += 16;
        }

        root.present().ok();
    }


    let buffer = rgb_to_rgba8(&rgb, width, height);

    on_done(Some(buffer));
}


fn fmt_bytes(b: f64) -> String {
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


fn band_polygon(
    points: &[ResourcePoint],
    min: impl Fn(&ResourcePoint) -> f64,
    max: impl Fn(&ResourcePoint) -> f64,
) -> Vec<(f64, f64)> {
    let fwd: Vec<(f64, f64)> = points.iter().map(|p| (p.bucket_index as f64, min(p))).collect();
    let rev: Vec<(f64, f64)> = points.iter().rev().map(|p| (p.bucket_index as f64, max(p))).collect();
    fwd.into_iter().chain(rev).collect()
}
