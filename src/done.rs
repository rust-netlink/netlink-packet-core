// SPDX-License-Identifier: MIT

use crate::{
    append_i32, parse_i32, DecodeError, DecodeErrorKind, EmitWriter, Emitable,
    EncodeError, EncodeErrorKind, ErrorContext, ExtendedAckAttribute, Field,
    Parseable, Rest,
};

const CODE: Field = 0..4;
const EXTENDED_ACK: Rest = 4..;
pub(crate) const DONE_HEADER_LEN: usize = EXTENDED_ACK.start;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct DoneBuffer<T> {
    buffer: T,
}

impl<T: AsRef<[u8]>> DoneBuffer<T> {
    /// Consume the packet, returning the underlying buffer.
    pub fn into_inner(self) -> T {
        self.buffer
    }

    /// Create a `DoneBuffer` from an empty buffer or one large enough to
    /// contain a `Done` header.
    ///
    /// An empty buffer represents the zero-sized `NLMSG_DONE` message some
    /// kernel subsystems send.
    pub fn new(buffer: T) -> Result<Self, DecodeError> {
        let packet = DoneBuffer { buffer };
        packet
            .check_buffer_length()
            .context("invalid DoneBuffer length")?;
        Ok(packet)
    }

    fn check_buffer_length(&self) -> Result<(), DecodeError> {
        let len = self.buffer.as_ref().len();
        if len != 0 && len < DONE_HEADER_LEN {
            Err(DecodeError::new(
                DecodeErrorKind::BufferTooSmall,
                format!(
                    "invalid DoneBuffer: length is {len} but DoneBuffer must \
                     be empty or at least {DONE_HEADER_LEN} bytes"
                ),
            ))
        } else {
            Ok(())
        }
    }

    /// Return the error code, if the wire message carries one.
    ///
    /// A zero-sized `Done` message has no code and returns `None`.
    pub fn code(&self) -> Option<i32> {
        let data = self.buffer.as_ref();
        if data.is_empty() {
            None
        } else {
            Some(parse_i32(&data[CODE]).unwrap())
        }
    }

    /// Return whether this message has a code field.
    ///
    /// Zero-sized `NLMSG_DONE` messages sent by some kernel subsystems do
    /// not contain a code.
    pub fn has_code(&self) -> bool {
        self.code().is_some()
    }

    /// Return a pointer to the extended ack attributes.
    ///
    /// The kernel appends these attributes after the error code when the
    /// `NETLINK_EXT_ACK` socket option is enabled. Use
    /// [`DoneMessage::extended_ack_message`] to get the kernel message.
    pub fn extended_ack(&self) -> &[u8] {
        let data = self.buffer.as_ref();
        if data.len() < DONE_HEADER_LEN {
            &[]
        } else {
            &data[EXTENDED_ACK]
        }
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> DoneBuffer<T> {
    /// Set the error code field.
    ///
    /// Returns an error for a zero-sized `Done` message, which has no code
    /// field.
    pub fn set_code(&mut self, value: i32) -> Result<(), EncodeError> {
        let data = self.buffer.as_mut();
        if data.len() < DONE_HEADER_LEN {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "cannot set the code on a zero-sized Done message",
            ));
        }
        data[CODE].copy_from_slice(&value.to_ne_bytes());
        Ok(())
    }
}

/// An `NLMSG_DONE` payload.
///
/// [`DoneMessage::code`] and [`DoneMessage::extended_ack`] are intentionally
/// public mutable fields so callers can inspect and adjust a parsed message.
/// Emission validates the combination: extended ACK attributes require a
/// code, and a message without a code must not carry extended ACK
/// attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DoneMessage {
    /// The error code, or `None` for a zero-sized message without a code
    /// field.
    pub code: Option<i32>,
    /// Extended ACK attributes appended after [`Self::code`].
    ///
    /// The kernel only appends attributes when the `NETLINK_EXT_ACK` socket
    /// option is enabled.
    ///
    /// This field is public so callers can inspect or adjust the attributes.
    /// If it is non-empty, [`Self::code`] must be `Some(_)`; emission rejects
    /// a message without a code otherwise.
    ///
    /// When this message is emitted in a [`NetlinkMessage`], a non-empty
    /// `extended_ack` causes [`NLM_F_ACK_TLVS`](crate::NLM_F_ACK_TLVS) to be
    /// set in the emitted header.
    ///
    /// [`NetlinkMessage`]: crate::NetlinkMessage
    pub extended_ack: Vec<ExtendedAckAttribute>,
}

impl Default for DoneMessage {
    fn default() -> Self {
        Self::new(0)
    }
}

impl DoneMessage {
    /// Create a done message with the given code and no extended ACK
    /// attributes.
    pub fn new(code: i32) -> Self {
        Self {
            code: Some(code),
            extended_ack: Vec::new(),
        }
    }

    /// Create a zero-sized `NLMSG_DONE` message without a code field.
    ///
    /// Some kernel subsystems send an empty `NLMSG_DONE` payload. This is
    /// distinct from [`DoneMessage::new`], which emits a four-byte code of
    /// the given value.
    pub fn empty() -> Self {
        Self {
            code: None,
            extended_ack: Vec::new(),
        }
    }

    /// Create a done message with extended ACK attributes.
    pub fn with_extended_ack(
        code: i32,
        extended_ack: Vec<ExtendedAckAttribute>,
    ) -> Self {
        Self {
            code: Some(code),
            extended_ack,
        }
    }

    /// Return whether the wire message carries a code field.
    pub fn has_code(&self) -> bool {
        self.code.is_some()
    }

    /// Return the human readable message from the extended ACK attributes, if
    /// the kernel provided one.
    pub fn extended_ack_message(&self) -> Option<&str> {
        self.extended_ack
            .iter()
            .find_map(|attribute| match attribute {
                ExtendedAckAttribute::Msg(msg) => Some(msg.as_str()),
                _ => None,
            })
    }
}

impl Emitable for DoneMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if let Some(code) = self.code {
            append_i32(out, code);
        } else {
            if !self.extended_ack.is_empty() {
                return Err(EncodeError::new(
                    EncodeErrorKind::InvalidValue,
                    "extended ACK attributes require a Done message code",
                ));
            }
        }
        self.extended_ack.emit_nested(out)
    }
}

impl<T: AsRef<[u8]>> Parseable<DoneBuffer<T>> for DoneMessage {
    fn parse(buf: &DoneBuffer<T>) -> Result<DoneMessage, DecodeError> {
        let data = buf.buffer.as_ref();
        if data.is_empty() {
            return Ok(DoneMessage::empty());
        }

        let code = buf.code().ok_or_else(|| {
            DecodeError::new(
                DecodeErrorKind::InvalidLength,
                "non-empty DoneBuffer has no code field",
            )
        })?;
        let extended_ack =
            Vec::<ExtendedAckAttribute>::parse(&data[EXTENDED_ACK])
                .context("failed to parse NLMSG_DONE extended ACK")?;
        Ok(DoneMessage::with_extended_ack(code, extended_ack))
    }
}

// test data are using hard coded little endian byte order, not for big-endian
#[cfg(not(target_endian = "big"))]
#[cfg(test)]
mod tests {
    use std::mem::size_of;

    use super::*;

    #[test]
    fn new_reports_decode_error_kind() {
        let err = DoneBuffer::new(vec![0; DONE_HEADER_LEN - 1]).unwrap_err();
        assert_eq!(err.kind(), crate::DecodeErrorKind::BufferTooSmall);
    }

    #[test]
    fn empty_buffer_is_zero_sized_done() {
        let buf = DoneBuffer::new(&[]).unwrap();
        assert_eq!(buf.code(), None);
        assert!(!buf.has_code());
        assert_eq!(buf.extended_ack(), &[]);
        assert_eq!(DoneMessage::parse(&buf).unwrap(), DoneMessage::empty());

        let mut emitted = Vec::new();
        DoneMessage::empty().emit(&mut emitted).unwrap();
        assert!(emitted.is_empty());

        let mut empty = [];
        let mut buf = DoneBuffer::new(&mut empty[..]).unwrap();
        assert!(buf.set_code(-22).is_err());

        let mut bytes = [0u8; DONE_HEADER_LEN];
        let mut buf = DoneBuffer::new(&mut bytes[..]).unwrap();
        buf.set_code(-22).unwrap();
        assert_eq!(buf.code(), Some(-22));
    }

    #[test]
    fn done_message_constructors() {
        assert_eq!(DoneMessage::new(0), DoneMessage::default());
        assert!(DoneMessage::new(0).has_code());
        assert!(!DoneMessage::empty().has_code());
        let msg = DoneMessage::with_extended_ack(
            -22,
            vec![ExtendedAckAttribute::Msg("oops".into())],
        );
        assert_eq!(msg.code, Some(-22));
        assert_eq!(msg.extended_ack_message(), Some("oops"));
    }

    #[test]
    fn serialize_and_parse() {
        let expected = DoneMessage::with_extended_ack(
            5,
            vec![
                ExtendedAckAttribute::Cookie(vec![1, 2, 3]),
                ExtendedAckAttribute::MissingType(7),
            ],
        );

        let mut extended_ack = Vec::new();
        expected.extended_ack.emit(&mut extended_ack).unwrap();

        let mut buf = Vec::new();
        expected.emit(&mut buf).unwrap();
        assert_eq!(buf.len(), size_of::<i32>() + extended_ack.len());

        let done_buf = DoneBuffer::new(&buf).unwrap();
        assert_eq!(done_buf.code(), expected.code);
        assert_eq!(done_buf.extended_ack(), extended_ack.as_slice());

        let got = DoneMessage::parse(&done_buf).unwrap();
        assert_eq!(got, expected);

        // Parsing an owned buffer must work as well.
        let owned_buf = DoneBuffer::new(buf).unwrap();
        assert_eq!(owned_buf.extended_ack(), extended_ack.as_slice());
        assert_eq!(DoneMessage::parse(&owned_buf).unwrap(), expected);
    }

    #[test]
    fn parse_real_nlmon_ext_ack_capture() {
        // Captured with nlmon while sending an RTM_GETLINK dump request with
        // strict checking enabled and an unsupported ifi_index filter. The
        // kernel replied with NLMSG_DONE carrying NLMSGERR_ATTR_MSG.
        #[rustfmt::skip]
        static PAYLOAD: [u8; 60] = [
            0xea, 0xff, 0xff, 0xff, 0x38, 0x00, 0x01, 0x00,
            0x46, 0x69, 0x6c, 0x74, 0x65, 0x72, 0x20, 0x62,
            0x79, 0x20, 0x64, 0x65, 0x76, 0x69, 0x63, 0x65,
            0x20, 0x69, 0x6e, 0x64, 0x65, 0x78, 0x20, 0x6e,
            0x6f, 0x74, 0x20, 0x73, 0x75, 0x70, 0x70, 0x6f,
            0x72, 0x74, 0x65, 0x64, 0x20, 0x66, 0x6f, 0x72,
            0x20, 0x6c, 0x69, 0x6e, 0x6b, 0x20, 0x64, 0x75,
            0x6d, 0x70, 0x73, 0x00,
        ];

        let buf = DoneBuffer::new(&PAYLOAD).unwrap();
        assert_eq!(buf.code(), Some(-22));
        assert_eq!(buf.extended_ack(), &PAYLOAD[4..]);

        let msg = DoneMessage::parse(&buf).unwrap();
        assert_eq!(msg.code, Some(-22));
        assert!(msg.has_code());
        assert_eq!(
            msg.extended_ack,
            vec![ExtendedAckAttribute::Msg(
                "Filter by device index not supported for link dumps".into()
            )]
        );
        assert_eq!(
            msg.extended_ack_message(),
            Some("Filter by device index not supported for link dumps")
        );
    }

    #[test]
    fn extended_ack_message_without_attributes() {
        let msg = DoneMessage::default();
        assert_eq!(msg.extended_ack_message(), None);
    }
}
