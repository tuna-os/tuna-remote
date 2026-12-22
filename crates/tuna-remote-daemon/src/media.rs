//! Media capture and decoding pipeline (Q4: direct H.264 over iroh QUIC).
//!
//! Under `media-gst`, captures from the portal PipeWire FD via GStreamer
//! (`pipewiresrc`) with VA-API / NVENC hardware encoding and `x264enc` fallback,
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

/// Select the preferred H.264 encoder pipeline string for GStreamer (VA-API -> NVENC -> x264).
///
/// The desktop delivers RGB. Without the NV12 step x264 keeps full colour resolution and
/// makes a "High 4:4:4" stream, which hardware decoders and OpenH264 cannot play. NV12
/// needs even sizes, and a shared window can have any size.
pub fn select_h264_encoder_description(has_vaapi: bool, has_nvenc: bool) -> &'static str {
    if has_vaapi {
        "vapostproc ! vah264enc rate-control=cbr bitrate=6000 target-usage=7"
    } else if has_nvenc {
        "videoconvert ! video/x-raw,format=NV12 ! nvh264enc preset=low-latency-hq bitrate=6000 zerolatency=true"
    } else {
        "videoconvert ! videoscale add-borders=false ! video/x-raw,format=NV12,pixel-aspect-ratio=1/1,width=[2,16384,2],height=[2,16384,2] ! x264enc tune=zerolatency speed-preset=ultrafast bitrate=4500 key-int-max=60"
    }
}

#[cfg(feature = "media-gst")]
pub mod gst_pipeline {
    use gstreamer as gst;
    use gstreamer::prelude::*;
    use gstreamer_app::{AppSink, AppSrc};
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
    use tuna_remote_protocol::{VideoFramePacket, MAX_VIDEO_FRAME_BYTES};

    use super::{
        select_h264_encoder_description, validate_untrusted_video_packet, DecodedFrame, MediaError,
    };

    pub fn init_gstreamer() -> Result<(), MediaError> {
        gst::init().map_err(|e| MediaError::Pipeline(e.to_string()))
    }

    /// Build a GStreamer capture pipeline reading from the portal-supplied PipeWire FD.
    pub fn build_pipewire_capture_pipeline(
        pipewire_fd: &std::os::fd::OwnedFd,
        node_id: u32,
    ) -> Result<(gst::Pipeline, AppSink), MediaError> {
        init_gstreamer()?;
        let has_vaapi = gst::ElementFactory::find("vah264enc").is_some();
        let has_nvenc = gst::ElementFactory::find("nvh264enc").is_some();
        let enc = select_h264_encoder_description(has_vaapi, has_nvenc);
        let desc = format!(
            "pipewiresrc fd={} path={} do-timestamp=true ! video/x-raw,max-framerate=60/1 ! {} ! h264parse ! video/x-h264,stream-format=byte-stream,alignment=au ! appsink name=sink sync=false max-buffers=2 drop=true",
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
    /// The size limit applies to what the stream itself says, before anything is decoded:
    /// the size in [`VideoFramePacket`] is only the sender's claim.
    ///
    /// Every buffer is a whole access unit, and the parser must know. Otherwise it waits for
    /// the next one to see where this one ends, and a desktop that stands still sends none.
    pub fn build_h264_decode_pipeline() -> Result<(gst::Pipeline, AppSrc, AppSink), MediaError> {
        init_gstreamer()?;
        let decoder = if gst::ElementFactory::find("vah264dec").is_some() {
            "vah264dec"
        } else {
            "avdec_h264"
        };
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
    }

    impl VideoCapturePipeline {
        /// Attach `appsink` callbacks and transition `pipeline` to `Playing`.
        pub fn start_from_pipeline(
            pipeline: gst::Pipeline,
            sink: &AppSink,
        ) -> Result<(Self, UnboundedReceiver<VideoFramePacket>), MediaError> {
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
            Ok((Self { pipeline }, rx))
        }

        /// Capture H.264 access units from a portal-supplied PipeWire FD.
        pub fn start_pipewire(
            pipewire_fd: &std::os::fd::OwnedFd,
            node_id: u32,
        ) -> Result<(Self, UnboundedReceiver<VideoFramePacket>), MediaError> {
            let (pipeline, sink) = build_pipewire_capture_pipeline(pipewire_fd, node_id)?;
            Self::start_from_pipeline(pipeline, &sink)
        }
    }

    impl Drop for VideoCapturePipeline {
        fn drop(&mut self) {
            let _ = self.pipeline.set_state(gst::State::Null);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_video_packets_and_prefers_hw_encoders_with_sw_fallback() {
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

        assert!(select_h264_encoder_description(true, false).contains("vah264enc"));
        assert!(select_h264_encoder_description(false, true).contains("nvh264enc"));
        assert!(select_h264_encoder_description(false, false).contains("x264enc"));
        assert!(select_h264_encoder_description(false, false).contains("format=NV12"));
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

        let (capture, mut rx) =
            gst_pipeline::VideoCapturePipeline::start_from_pipeline(pipeline.clone(), &sink)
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

    /// A desktop on which nothing moves sends one frame and then no more.
    #[cfg(feature = "media-gst")]
    #[test]
    fn a_single_frame_is_shown_without_waiting_for_the_next() {
        use gst_pipeline::{build_h264_decode_pipeline, init_gstreamer};
        use gstreamer::prelude::*;
        init_gstreamer().unwrap();
        for e in ["videotestsrc", "x264enc", "h264parse", "avdec_h264"] {
            if gstreamer::ElementFactory::find(e).is_none() {
                eprintln!("skipping: GStreamer element {e} unavailable");
                return;
            }
        }
        let wait = gstreamer::ClockTime::from_seconds(5);
        let enc = gstreamer::parse::launch(&format!(
            "videotestsrc num-buffers=1 ! video/x-raw,width=800,height=600 ! {} ! h264parse \
             ! video/x-h264,stream-format=byte-stream,alignment=au ! appsink name=sink sync=false",
            select_h264_encoder_description(false, false)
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
        let sample = enc_sink.try_pull_sample(wait).expect("one encoded frame");
        let bytes = sample.buffer().unwrap().map_readable().unwrap().to_vec();

        let (dec, src, sink) = build_h264_decode_pipeline().unwrap();
        dec.set_state(gstreamer::State::Playing).unwrap();
        let mut frame = gstreamer::Buffer::from_slice(bytes);
        frame.get_mut().unwrap().set_pts(gstreamer::ClockTime::ZERO);
        src.push_buffer(frame).unwrap();
        let shown = sink.try_pull_sample(wait).is_some();
        enc.set_state(gstreamer::State::Null).unwrap();
        dec.set_state(gstreamer::State::Null).unwrap();
        assert!(shown, "the decoder holds the frame back");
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
