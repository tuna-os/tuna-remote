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
pub fn select_h264_encoder_description(has_vaapi: bool, has_nvenc: bool) -> &'static str {
    if has_vaapi {
        "vapostproc ! vah264enc rate-control=cbr bitrate=6000 target-usage=7"
    } else if has_nvenc {
        "videoconvert ! nvh264enc preset=low-latency-hq bitrate=6000 zerolatency=true"
    } else {
        "videoconvert ! x264enc tune=zerolatency speed-preset=ultrafast bitrate=4500 key-int-max=60"
    }
}

#[cfg(feature = "media-gst")]
pub mod gst_pipeline {
    use gstreamer as gst;
    use gstreamer::prelude::*;
    use gstreamer_app::{AppSink, AppSrc};
    use std::os::fd::AsRawFd;

    use super::{select_h264_encoder_description, DecodedFrame, MediaError};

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
    pub fn build_h264_decode_pipeline() -> Result<(gst::Pipeline, AppSrc, AppSink), MediaError> {
        init_gstreamer()?;
        let decoder = if gst::ElementFactory::find("vah264dec").is_some() {
            "vah264dec"
        } else {
            "avdec_h264"
        };
        let desc = format!(
            "appsrc name=src is-live=true format=time ! h264parse ! {} ! videoconvert ! video/x-raw,format=RGBA ! appsink name=sink sync=false max-buffers=2 drop=true",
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
    }
}
