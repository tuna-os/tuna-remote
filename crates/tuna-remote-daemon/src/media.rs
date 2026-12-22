//! Media capture and decoding pipeline (Q4: direct H.264 over iroh QUIC).
//!
//! Under `media-gst`, captures from the portal PipeWire FD via GStreamer
//! (`pipewiresrc`) with VA-API / NVENC hardware encoding and a software fallback,
//! and decodes incoming H.264 access units with strict bounded frame validation.

use thiserror::Error;
use tuna_remote_protocol::{VideoFramePacket, MAX_VIDEO_FRAME_BYTES};

#[derive(Debug, Error)]
pub enum MediaError {
    #[error("video packet exceeds {MAX_VIDEO_FRAME_BYTES} bytes")]
    PacketTooLarge,

    #[error("video packet has empty payload or invalid dimensions")]
    InvalidPacket,

    #[error("gstreamer pipeline error: {0}")]
    Pipeline(String),
}

/// Decoded RGBA / BGRA frame ready for GTK4 texture upload.
#[derive(Clone, Debug)]
pub struct DecodedFrame {
    pub width: u32,
    pub height: u32,
    pub stride: usize,
    pub rgba: Vec<u8>,
}

/// Validate untrusted incoming video packet bounds before passing to any decoder.
pub fn validate_untrusted_video_packet(pkt: &VideoFramePacket) -> Result<(), MediaError> {
    if pkt.h264_au.is_empty()
        || pkt.width == 0
        || pkt.height == 0
        || pkt.width > 7680
        || pkt.height > 4320
    {
        return Err(MediaError::InvalidPacket);
    }
    if pkt.h264_au.len() > MAX_VIDEO_FRAME_BYTES {
        return Err(MediaError::PacketTooLarge);
    }
    Ok(())
}

/// H.264 encoders with their pipeline, the best first: the GPU, x264, then OpenH264, which
/// distributions such as Fedora ship where they leave x264 out.
///
/// The desktop delivers RGB. Without the NV12 step x264 keeps full colour resolution and
/// makes a "High 4:4:4" stream, which hardware decoders and OpenH264 cannot play. The
/// software encoders need even sizes, and a shared window can have any size.
const H264_ENCODERS: [(&str, &str); 4] = [
    ("vah264enc", "vapostproc ! vah264enc rate-control=cbr bitrate=6000 target-usage=7"),
    ("nvh264enc", "videoconvert ! video/x-raw,format=NV12 ! nvh264enc preset=low-latency-hq bitrate=6000 zerolatency=true"),
    ("x264enc", "videoconvert ! videoscale add-borders=false ! video/x-raw,format=NV12,pixel-aspect-ratio=1/1,width=[2,16384,2],height=[2,16384,2] ! x264enc tune=zerolatency speed-preset=ultrafast bitrate=4500 key-int-max=60"),
    ("openh264enc", "videoconvert ! videoscale add-borders=false ! video/x-raw,format=I420,pixel-aspect-ratio=1/1,width=[2,16384,2],height=[2,16384,2] ! openh264enc complexity=low rate-control=bitrate bitrate=4500000 gop-size=60"),
];

/// H.264 decoders, the best first.
const H264_DECODERS: [&str; 3] = ["vah264dec", "avdec_h264", "openh264dec"];

/// The pipeline of the best H.264 encoder that `installed` knows.
pub fn select_h264_encoder_description(installed: impl Fn(&str) -> bool) -> Option<&'static str> {
    H264_ENCODERS
        .iter()
        .find(|(name, _)| installed(name))
        .map(|(_, pipeline)| *pipeline)
}

/// The name of the best H.264 decoder that `installed` knows.
pub fn select_h264_decoder(installed: impl Fn(&str) -> bool) -> Option<&'static str> {
    H264_DECODERS.into_iter().find(|name| installed(name))
}

#[cfg(feature = "media-gst")]
pub mod gst_pipeline {
    use gstreamer as gst;
    use gstreamer::prelude::*;
    use gstreamer_app::{AppSink, AppSrc};
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
    use tuna_remote_protocol::{VideoFramePacket, MAX_VIDEO_FRAME_BYTES};

    use crate::pacing::FramePacer;

    use super::{
        select_h264_decoder, select_h264_encoder_description, validate_untrusted_video_packet,
        DecodedFrame, MediaError,
    };

    /// Holds the newest picture while the capture waits for the connection.
    pub(super) const PACED_QUEUE: &str =
        "queue name=pace leaky=downstream max-size-buffers=1 max-size-bytes=0 max-size-time=0";

    /// Let a picture leave the queue only when the connection has room for it.
    fn pace(pipeline: &gst::Pipeline, pacer: Arc<FramePacer>) {
        let pad = pipeline.by_name("pace").and_then(|q| q.static_pad("src"));
        if let Some(pad) = pad {
            pad.add_probe(gst::PadProbeType::BUFFER, move |_, _| {
                pacer.wait_for_room();
                gst::PadProbeReturn::Ok
            });
        }
    }

    fn installed(element: &str) -> bool {
        gst::ElementFactory::find(element).is_some()
    }

    pub fn init_gstreamer() -> Result<(), MediaError> {
        gst::init().map_err(|e| MediaError::Pipeline(e.to_string()))
    }

    /// Build a GStreamer capture pipeline reading from the portal-supplied PipeWire FD.
    pub fn build_pipewire_capture_pipeline(
        pipewire_fd: &std::os::fd::OwnedFd,
        node_id: u32,
    ) -> Result<(gst::Pipeline, AppSink), MediaError> {
        init_gstreamer()?;
        let enc = select_h264_encoder_description(installed)
            .ok_or_else(|| MediaError::Pipeline("no H.264 encoder is installed".into()))?;
        let desc = format!(
            "pipewiresrc fd={} path={} do-timestamp=true ! video/x-raw,max-framerate=60/1 ! {PACED_QUEUE} ! {} ! h264parse ! video/x-h264,stream-format=byte-stream,alignment=au ! appsink name=sink sync=false max-buffers=2 drop=true",
            pipewire_fd.as_raw_fd(),
            node_id,
            enc
        );
        let elem = gst::parse::launch(&desc).map_err(|e| MediaError::Pipeline(e.to_string()))?;
        let pipeline = elem
            .downcast::<gst::Pipeline>()
            .map_err(|_| MediaError::Pipeline("not a pipeline".into()))?;
        let sink = pipeline
            .by_name("sink")
            .and_then(|e| e.downcast::<AppSink>().ok())
            .ok_or_else(|| MediaError::Pipeline("missing appsink".into()))?;
        Ok((pipeline, sink))
    }

    /// Build a GStreamer H.264 decoder pipeline producing RGBA frames for GTK4.
    ///
    /// Each buffer must hold one whole access unit. The caps say so, or the parser would hold
    /// a frame back until the next one: on a desktop that stands still, the last change would
    /// not show.
    ///
    /// The size limit applies to what the stream itself says, before anything is decoded:
    /// the size in [`VideoFramePacket`] is only the sender's claim.
    pub fn build_h264_decode_pipeline() -> Result<(gst::Pipeline, AppSrc, AppSink), MediaError> {
        init_gstreamer()?;
        let decoder = select_h264_decoder(installed)
            .ok_or_else(|| MediaError::Pipeline("no H.264 decoder is installed".into()))?;
        decode_pipeline_with(decoder)
    }

    pub(super) fn decode_pipeline_with(
        decoder: &str,
    ) -> Result<(gst::Pipeline, AppSrc, AppSink), MediaError> {
        let desc = format!(
            "appsrc name=src is-live=true format=time caps=video/x-h264,stream-format=byte-stream,alignment=au ! h264parse ! video/x-h264,width=[1,7680],height=[1,4320] ! {} ! videoconvert ! video/x-raw,format=RGBA ! appsink name=sink sync=false max-buffers=2 drop=true",
            decoder
        );
        let elem = gst::parse::launch(&desc).map_err(|e| MediaError::Pipeline(e.to_string()))?;
        let pipeline = elem
            .downcast::<gst::Pipeline>()
            .map_err(|_| MediaError::Pipeline("not a pipeline".into()))?;
        let src = pipeline
            .by_name("src")
            .and_then(|e| e.downcast::<AppSrc>().ok())
            .ok_or_else(|| MediaError::Pipeline("missing appsrc".into()))?;
        let sink = pipeline
            .by_name("sink")
            .and_then(|e| e.downcast::<AppSink>().ok())
            .ok_or_else(|| MediaError::Pipeline("missing appsink".into()))?;
        let _ = std::marker::PhantomData::<DecodedFrame>;
        Ok((pipeline, src, sink))
    }

    /// Extract and validate a [`VideoFramePacket`] from a GStreamer `appsink` sample.
    pub fn sample_to_video_packet(
        sample: &gst::Sample,
        seq: u64,
    ) -> Result<VideoFramePacket, MediaError> {
        let buffer = sample
            .buffer()
            .ok_or_else(|| MediaError::Pipeline("sample missing buffer".into()))?;
        let caps = sample
            .caps()
            .ok_or_else(|| MediaError::Pipeline("sample missing caps".into()))?;
        let st = caps
            .structure(0)
            .ok_or_else(|| MediaError::Pipeline("caps missing structure".into()))?;
        let width_i = st
            .get::<i32>("width")
            .map_err(|_| MediaError::InvalidPacket)?;
        let height_i = st
            .get::<i32>("height")
            .map_err(|_| MediaError::InvalidPacket)?;
        if width_i <= 0 || height_i <= 0 {
            return Err(MediaError::InvalidPacket);
        }
        let map = buffer
            .map_readable()
            .map_err(|_| MediaError::Pipeline("failed to map sample buffer".into()))?;
        if map.is_empty() {
            return Err(MediaError::InvalidPacket);
        }
        if map.len() > MAX_VIDEO_FRAME_BYTES {
            return Err(MediaError::PacketTooLarge);
        }
        let pts_us = buffer.pts().map(|t| t.useconds()).unwrap_or(0);
        let keyframe = !buffer.flags().contains(gst::BufferFlags::DELTA_UNIT);
        let pkt = VideoFramePacket {
            seq,
            pts_us,
            width: width_i as u32,
            height: height_i as u32,
            keyframe,
            h264_au: map.as_slice().to_vec(),
        };
        validate_untrusted_video_packet(&pkt)?;
        Ok(pkt)
    }

    /// Live GStreamer capture pipeline emitting bounded H.264 [`VideoFramePacket`]s.
    ///
    /// Transitions the pipeline to `gst::State::Null` on drop so PipeWire streams
    /// tear down immediately when a session ends or is revoked.
    pub struct VideoCapturePipeline {
        pipeline: gst::Pipeline,
        pacer: Arc<FramePacer>,
    }

    impl VideoCapturePipeline {
        /// Attach `appsink` callbacks and transition `pipeline` to `Playing`.
        pub fn start_from_pipeline(
            pipeline: gst::Pipeline,
            sink: &AppSink,
            pacer: Arc<FramePacer>,
        ) -> Result<(Self, UnboundedReceiver<VideoFramePacket>), MediaError> {
            pace(&pipeline, pacer.clone());
            let (tx, rx) = unbounded_channel();
            let seq = AtomicU64::new(0);
            sink.set_callbacks(
                gstreamer_app::AppSinkCallbacks::builder()
                    .new_sample(move |s| {
                        let sample = s.pull_sample().map_err(|_| gst::FlowError::Eos)?;
                        let idx = seq.fetch_add(1, Ordering::Relaxed);
                        let pkt = sample_to_video_packet(&sample, idx)
                            .map_err(|_| gst::FlowError::Error)?;
                        if tx.send(pkt).is_err() {
                            return Err(gst::FlowError::Eos);
                        }
                        Ok(gst::FlowSuccess::Ok)
                    })
                    .build(),
            );
            if let Err(e) = pipeline.set_state(gst::State::Playing) {
                let _ = pipeline.set_state(gst::State::Null);
                return Err(MediaError::Pipeline(e.to_string()));
            }
            Ok((Self { pipeline, pacer }, rx))
        }

        /// Capture H.264 access units from a portal-supplied PipeWire FD.
        pub fn start_pipewire(
            pipewire_fd: &std::os::fd::OwnedFd,
            node_id: u32,
            pacer: Arc<FramePacer>,
        ) -> Result<(Self, UnboundedReceiver<VideoFramePacket>), MediaError> {
            let (pipeline, sink) = build_pipewire_capture_pipeline(pipewire_fd, node_id)?;
            Self::start_from_pipeline(pipeline, &sink, pacer)
        }
    }

    impl Drop for VideoCapturePipeline {
        fn drop(&mut self) {
            // The pipeline stops only when none of its threads waits.
            self.pacer.stop();
            let _ = self.pipeline.set_state(gst::State::Null);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_video_packets() {
        let ok = VideoFramePacket {
            seq: 1,
            pts_us: 16_666,
            width: 1920,
            height: 1080,
            keyframe: true,
            h264_au: vec![0, 0, 0, 1, 0x65],
        };
        validate_untrusted_video_packet(&ok).unwrap();

        let bad_dims = VideoFramePacket {
            width: 0,
            ..ok.clone()
        };
        assert!(validate_untrusted_video_packet(&bad_dims).is_err());

        let too_huge = VideoFramePacket {
            h264_au: vec![0xAA; MAX_VIDEO_FRAME_BYTES + 1],
            ..ok
        };
        assert!(matches!(
            validate_untrusted_video_packet(&too_huge),
            Err(MediaError::PacketTooLarge)
        ));
    }

    #[test]
    fn prefers_hardware_codecs_and_falls_back_to_software() {
        let encoder = |have: &'static [&'static str]| {
            select_h264_encoder_description(move |name| have.contains(&name))
        };
        assert!(
            encoder(&["openh264enc", "x264enc", "nvh264enc", "vah264enc"])
                .unwrap()
                .contains("! vah264enc")
        );
        assert!(encoder(&["x264enc", "nvh264enc"])
            .unwrap()
            .contains("! nvh264enc"));
        let x264 = encoder(&["openh264enc", "x264enc"]).unwrap();
        assert!(x264.contains("! x264enc") && x264.contains("format=NV12"));
        assert!(encoder(&["openh264enc"]).unwrap().contains("! openh264enc"));
        assert_eq!(encoder(&[]), None);

        let decoder =
            |have: &'static [&'static str]| select_h264_decoder(move |name| have.contains(&name));
        assert_eq!(
            decoder(&["openh264dec", "avdec_h264", "vah264dec"]),
            Some("vah264dec")
        );
        assert_eq!(decoder(&["openh264dec", "avdec_h264"]), Some("avdec_h264"));
        assert_eq!(decoder(&["openh264dec"]), Some("openh264dec"));
        assert_eq!(decoder(&[]), None);
    }

    /// Every software encoder must make a stream that every software decoder can play,
    /// also when the shared window has odd sizes.
    #[cfg(feature = "media-gst")]
    #[test]
    fn software_encoders_and_decoders_work_together() {
        use gstreamer::prelude::*;
        gst_pipeline::init_gstreamer().unwrap();
        for (encoder, pipeline) in &H264_ENCODERS[2..] {
            for decoder in &H264_DECODERS[1..] {
                if [*encoder, *decoder, "videotestsrc", "h264parse"]
                    .iter()
                    .any(|e| gstreamer::ElementFactory::find(e).is_none())
                {
                    eprintln!("skipping: {encoder} or {decoder} unavailable");
                    continue;
                }
                let p = gstreamer::parse::launch(&format!(
                    "videotestsrc num-buffers=5 ! video/x-raw,format=BGRx,width=801,height=601 \
                     ! {pipeline} ! h264parse ! {decoder} ! videoconvert \
                     ! video/x-raw,format=RGBA ! appsink name=sink sync=false"
                ))
                .unwrap()
                .downcast::<gstreamer::Pipeline>()
                .unwrap();
                let sink = p.by_name("sink").unwrap();
                let sink = sink.downcast::<gstreamer_app::AppSink>().unwrap();
                p.set_state(gstreamer::State::Playing).unwrap();
                let mut frames = 0;
                while sink
                    .try_pull_sample(gstreamer::ClockTime::from_seconds(20))
                    .is_some()
                {
                    frames += 1;
                }
                p.set_state(gstreamer::State::Null).unwrap();
                assert_eq!(frames, 5, "{encoder} to {decoder}");
            }
        }
    }

    #[cfg(feature = "media-gst")]
    #[test]
    fn sample_to_video_packet_rejects_empty_and_oversized_buffers() {
        gst_pipeline::init_gstreamer().unwrap();
        let caps = gstreamer::Caps::builder("video/x-h264")
            .field("width", 1280i32)
            .field("height", 720i32)
            .build();

        let empty_sample = gstreamer::Sample::builder()
            .buffer(&gstreamer::Buffer::new())
            .caps(&caps)
            .build();
        assert!(gst_pipeline::sample_to_video_packet(&empty_sample, 2).is_err());

        let huge_sample = gstreamer::Sample::builder()
            .buffer(&gstreamer::Buffer::from_slice(vec![
                0xAA;
                MAX_VIDEO_FRAME_BYTES
                    + 1
            ]))
            .caps(&caps)
            .build();
        assert!(matches!(
            gst_pipeline::sample_to_video_packet(&huge_sample, 3),
            Err(MediaError::PacketTooLarge)
        ));
    }

    #[cfg(feature = "media-gst")]
    #[tokio::test]
    async fn pipewire_capture_pipeline_emits_bounded_video_packets_and_stops_on_drop() {
        use gstreamer::prelude::*;

        gst_pipeline::init_gstreamer().unwrap();
        // Minimal environments without gst-plugins-base lack appsrc/appsink; skip there.
        if gstreamer::ElementFactory::find("appsrc").is_none()
            || gstreamer::ElementFactory::find("appsink").is_none()
        {
            eprintln!("skipping: appsrc/appsink GStreamer elements unavailable");
            return;
        }
        let elem = gstreamer::parse::launch(
            "appsrc name=src is-live=true format=time ! video/x-h264,width=1280,height=720 ! appsink name=sink sync=false",
        )
        .unwrap();
        let pipeline = elem.downcast::<gstreamer::Pipeline>().unwrap();
        let src = pipeline
            .by_name("src")
            .unwrap()
            .downcast::<gstreamer_app::AppSrc>()
            .unwrap();
        let sink = pipeline
            .by_name("sink")
            .unwrap()
            .downcast::<gstreamer_app::AppSink>()
            .unwrap();
        let caps = gstreamer::Caps::builder("video/x-h264")
            .field("width", 1280i32)
            .field("height", 720i32)
            .build();
        src.set_caps(Some(&caps));

        let (capture, mut rx) = gst_pipeline::VideoCapturePipeline::start_from_pipeline(
            pipeline.clone(),
            &sink,
            Default::default(),
        )
        .unwrap();

        let mut key_buf = gstreamer::Buffer::from_slice(vec![0, 0, 0, 1, 0x65, 0x88]);
        key_buf
            .get_mut()
            .unwrap()
            .set_pts(gstreamer::ClockTime::from_useconds(16_666));
        src.push_buffer(key_buf).unwrap();

        let mut delta_buf = gstreamer::Buffer::from_slice(vec![0, 0, 0, 1, 0x41, 0x9a]);
        {
            let b = delta_buf.get_mut().unwrap();
            b.set_pts(gstreamer::ClockTime::from_useconds(33_333));
            b.set_flags(gstreamer::BufferFlags::DELTA_UNIT);
        }
        src.push_buffer(delta_buf).unwrap();

        let p0 = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p0.seq, 0);
        assert_eq!(p0.pts_us, 16_666);
        assert_eq!((p0.width, p0.height), (1280, 720));
        assert!(p0.keyframe);
        assert_eq!(p0.h264_au, vec![0, 0, 0, 1, 0x65, 0x88]);

        let p1 = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p1.seq, 1);
        assert_eq!(p1.pts_us, 33_333);
        assert!(!p1.keyframe);
        assert_eq!(p1.h264_au, vec![0, 0, 0, 1, 0x41, 0x9a]);

        drop(capture);
        let (_, cur, _) = pipeline.state(gstreamer::ClockTime::from_mseconds(500));
        assert_eq!(cur, gstreamer::State::Null);
    }

    #[cfg(feature = "media-gst")]
    #[tokio::test]
    async fn a_waiting_capture_skips_to_the_newest_picture_and_can_be_stopped() {
        use gst_pipeline::{init_gstreamer, VideoCapturePipeline, PACED_QUEUE};
        use gstreamer::prelude::*;
        use std::{sync::Arc, time::Duration};
        init_gstreamer().unwrap();
        for e in ["appsrc", "appsink", "queue"] {
            if gstreamer::ElementFactory::find(e).is_none() {
                eprintln!("skipping: GStreamer element {e} unavailable");
                return;
            }
        }
        let pipeline = gstreamer::parse::launch(&format!(
            "appsrc name=src is-live=true format=time ! video/x-h264,width=64,height=64 \
             ! {PACED_QUEUE} ! appsink name=sink sync=false"
        ))
        .unwrap()
        .downcast::<gstreamer::Pipeline>()
        .unwrap();
        let get = |name| pipeline.by_name(name).unwrap();
        let sink = get("sink").downcast::<gstreamer_app::AppSink>().unwrap();
        let src = get("src").downcast::<gstreamer_app::AppSrc>().unwrap();
        let pacer = Arc::<crate::pacing::FramePacer>::default();
        let (capture, mut rx) =
            VideoCapturePipeline::start_from_pipeline(pipeline.clone(), &sink, pacer.clone())
                .unwrap();
        let push = |n: u8| {
            src.push_buffer(gstreamer::Buffer::from_slice([n])).unwrap();
        };
        let pause = || tokio::time::sleep(Duration::from_millis(300));

        let late = pacer.frame_sent();
        pause().await;
        for n in 1..=9 {
            push(n);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(rx.try_recv().is_err(), "the connection has no room");
        drop(late);
        pause().await;
        let mut got = Vec::new();
        while let Ok(pkt) = rx.try_recv() {
            got.push(pkt.h264_au[0]);
        }
        // The picture that was already waiting, then the newest.
        assert_eq!(got, [1, 9]);

        let _late = pacer.frame_sent();
        pause().await;
        push(10);
        pause().await;
        let stopped = tokio::task::spawn_blocking(move || drop(capture));
        tokio::time::timeout(Duration::from_secs(5), stopped)
            .await
            .expect("a waiting capture stops at once")
            .unwrap();
    }

    /// Encode a few test frames of the given size and count what the decoder returns.
    #[cfg(feature = "media-gst")]
    fn decoded_frames(width: u32, height: u32) -> Option<usize> {
        use gst_pipeline::{build_h264_decode_pipeline, init_gstreamer};
        use gstreamer::prelude::*;
        init_gstreamer().unwrap();
        for e in ["videotestsrc", "x264enc", "h264parse", "avdec_h264"] {
            if gstreamer::ElementFactory::find(e).is_none() {
                eprintln!("skipping: GStreamer element {e} unavailable");
                return None;
            }
        }
        let wait = gstreamer::ClockTime::from_seconds(20);
        let enc = gstreamer::parse::launch(&format!(
            "videotestsrc num-buffers=3 ! video/x-raw,width={width},height={height} ! videoconvert \
             ! x264enc tune=zerolatency speed-preset=ultrafast \
             ! video/x-h264,stream-format=byte-stream,alignment=au ! appsink name=sink sync=false"
        ))
        .unwrap()
        .downcast::<gstreamer::Pipeline>()
        .unwrap();
        let enc_sink = enc
            .by_name("sink")
            .unwrap()
            .downcast::<gstreamer_app::AppSink>()
            .unwrap();
        enc.set_state(gstreamer::State::Playing).unwrap();
        let (dec, src, sink) = build_h264_decode_pipeline().unwrap();
        sink.set_property("drop", false);
        sink.set_property("max-buffers", 0u32);
        dec.set_state(gstreamer::State::Playing).unwrap();
        while let Some(sample) = enc_sink.try_pull_sample(wait) {
            let bytes = sample.buffer().unwrap().map_readable().unwrap().to_vec();
            let _ = src.push_buffer(gstreamer::Buffer::from_slice(bytes));
        }
        let _ = src.end_of_stream();
        let mut frames = 0;
        while sink
            .try_pull_sample(gstreamer::ClockTime::from_seconds(3))
            .is_some()
        {
            frames += 1;
        }
        enc.set_state(gstreamer::State::Null).unwrap();
        dec.set_state(gstreamer::State::Null).unwrap();
        Some(frames)
    }

    /// A desktop that stands still sends nothing more, so a frame must not wait for the next.
    #[cfg(feature = "media-gst")]
    #[test]
    fn every_frame_is_shown_without_waiting_for_the_next_one() {
        use gstreamer::prelude::*;
        gst_pipeline::init_gstreamer().unwrap();
        for (encoder, pipeline) in &H264_ENCODERS[2..] {
            for decoder in &H264_DECODERS[1..] {
                if [*encoder, *decoder, "videotestsrc", "h264parse"]
                    .iter()
                    .any(|e| gstreamer::ElementFactory::find(e).is_none())
                {
                    eprintln!("skipping: {encoder} or {decoder} unavailable");
                    continue;
                }
                let enc = gstreamer::parse::launch(&format!(
                    "videotestsrc num-buffers=3 ! video/x-raw,format=BGRx,width=800,height=600 \
                     ! {pipeline} ! h264parse \
                     ! video/x-h264,stream-format=byte-stream,alignment=au \
                     ! appsink name=sink sync=false"
                ))
                .unwrap()
                .downcast::<gstreamer::Pipeline>()
                .unwrap();
                let enc_sink = enc.by_name("sink").unwrap();
                let enc_sink = enc_sink.downcast::<gstreamer_app::AppSink>().unwrap();
                enc.set_state(gstreamer::State::Playing).unwrap();
                let (dec, src, sink) = gst_pipeline::decode_pipeline_with(decoder).unwrap();
                dec.set_state(gstreamer::State::Playing).unwrap();
                let wait = gstreamer::ClockTime::from_seconds(5);
                for frame in 1..=3 {
                    let sample = enc_sink.try_pull_sample(wait).unwrap();
                    let bytes = sample.buffer().unwrap().map_readable().unwrap().to_vec();
                    src.push_buffer(gstreamer::Buffer::from_slice(bytes))
                        .unwrap();
                    assert!(
                        sink.try_pull_sample(wait).is_some(),
                        "frame {frame} is held back, {encoder} to {decoder}"
                    );
                }
                enc.set_state(gstreamer::State::Null).unwrap();
                dec.set_state(gstreamer::State::Null).unwrap();
            }
        }
    }

    #[cfg(feature = "media-gst")]
    #[test]
    fn decoder_refuses_a_stream_larger_than_the_size_limit() {
        if let Some(n) = decoded_frames(640, 360) {
            assert_eq!(n, 3);
        }
        if let Some(n) = decoded_frames(8192, 256) {
            assert_eq!(
                n, 0,
                "the stream's own size must be checked, not the packet's claim"
            );
        }
    }
}
