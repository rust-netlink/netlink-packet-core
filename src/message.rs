// SPDX-License-Identifier: MIT

use std::fmt::Debug;

use crate::{
    append_bytes,
    buffer::NETLINK_HEADER_LEN,
    payload::{NLMSG_DONE, NLMSG_ERROR, NLMSG_NOOP, NLMSG_OVERRUN},
    DecodeError, DoneBuffer, DoneMessage, EmitWriter, Emitable, EncodeError,
    EncodeErrorKind, ErrorBuffer, ErrorContext, ErrorMessage, NetlinkBuffer,
    NetlinkDeserializable, NetlinkHeader, NetlinkMessagePayload,
    NetlinkPayload, Parseable, NLM_F_ACK_TLVS, NLM_F_CAPPED, NLM_F_MULTIPART,
};

/// Represent a netlink message.
///
/// When this message is emitted (with [`Emitable::emit`]), the netlink
/// header written to the output gets its `length` from the number of bytes
/// emitted and its `message_type` from `self.payload.message_type()`. They are
/// not taken from `self.header`, which is left unchanged by emission. Emit a
/// [`NetlinkHeader`] built with [`NetlinkHeader::from_wire`] directly instead
/// to write its fields verbatim.
///
/// If the payload contains extended ACK attributes, emission also sets
/// [`NLM_F_ACK_TLVS`] in the emitted header, even when `self.header.flags`
/// does not contain it. `self.header` is not modified.
///
/// If the payload is [`NetlinkPayload::Done`], emission sets
/// [`NLM_F_MULTIPART`] in the emitted header. This matches the kernel, which
/// marks `NLMSG_DONE` dump terminators with `NLM_F_MULTI` (`NLM_F_MULTIPART`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct NetlinkMessage<I> {
    /// Message header (this is common to all the netlink protocols)
    pub header: NetlinkHeader,
    /// Inner message, which depends on the netlink protocol being used.
    pub payload: NetlinkPayload<I>,
}

impl<I> NetlinkMessage<I> {
    /// Create a new netlink message from the given header and payload.
    ///
    /// For an outbound message, construct the header with
    /// [`NetlinkHeader::new`].
    pub fn new(header: NetlinkHeader, payload: NetlinkPayload<I>) -> Self {
        NetlinkMessage { header, payload }
    }

    /// Consume this message and return its header and payload
    pub fn into_parts(self) -> (NetlinkHeader, NetlinkPayload<I>) {
        (self.header, self.payload)
    }
}

impl<I> NetlinkMessage<I>
where
    I: NetlinkDeserializable,
{
    /// Parse an already validated netlink buffer.
    ///
    /// Use this when the caller already validated the buffer, for example to
    /// determine the datagram length, and wants to avoid validating it a
    /// second time. [`deserialize`](Self::deserialize) is the byte-slice
    /// convenience wrapper.
    pub fn parse_buffer<T>(
        buffer: &NetlinkBuffer<T>,
    ) -> Result<Self, DecodeError>
    where
        T: AsRef<[u8]>,
    {
        use self::NetlinkPayload::*;

        let header =
            <NetlinkHeader as Parseable<NetlinkBuffer<T>>>::parse(buffer)
                .context("failed parsing NetlinkHeader")?;

        let bytes = buffer.payload();
        let payload = match header.message_type {
            NLMSG_ERROR => {
                let msg = ErrorBuffer::new(&bytes, header.flags)
                    .and_then(|buf| ErrorMessage::parse(&buf))
                    .context("failed parsing NLMSG_ERROR")?;
                Error(msg)
            }
            NLMSG_NOOP => Noop,
            NLMSG_DONE if header.flags & NLM_F_MULTIPART != 0 => {
                let msg = DoneBuffer::new(&bytes)
                    .and_then(|buf| DoneMessage::parse(&buf))
                    .context("failed to parse NLMSG_DONE")?;
                Done(msg)
            }
            NLMSG_OVERRUN => Overrun(bytes.to_vec()),
            message_type => InnerMessage(
                I::deserialize(&header, bytes).with_context(|| {
                    format!("failed to parse message with type {message_type}")
                })?,
            ),
        };
        Ok(NetlinkMessage { header, payload })
    }

    /// Parse the given buffer as a netlink message.
    ///
    /// This validates `buffer` and then calls
    /// [`parse_buffer`](Self::parse_buffer). Any `AsRef<[u8]>` is accepted,
    /// such as `&[u8]`, `Vec<u8>`, or a fixed-size array. If you already have
    /// a validated [`NetlinkBuffer`], call `parse_buffer` directly to avoid
    /// validating twice.
    pub fn deserialize(buffer: impl AsRef<[u8]>) -> Result<Self, DecodeError> {
        let bytes = buffer.as_ref();
        let netlink_buffer = NetlinkBuffer::new(bytes)
            .context("failed deserializing NetlinkMessage")?;
        Self::parse_buffer(&netlink_buffer)
    }
}

impl<T, I> Parseable<NetlinkBuffer<T>> for NetlinkMessage<I>
where
    T: AsRef<[u8]>,
    I: NetlinkDeserializable,
{
    fn parse(buf: &NetlinkBuffer<T>) -> Result<Self, DecodeError> {
        Self::parse_buffer(buf)
    }
}

impl<I> Emitable for NetlinkMessage<I>
where
    I: NetlinkMessagePayload,
{
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        use self::NetlinkPayload::*;

        let start = out.len();
        let message_type = self.payload.message_type();
        let mut flags = if self.payload.has_extended_ack() {
            self.header.flags | NLM_F_ACK_TLVS
        } else {
            self.header.flags
        };
        if matches!(&self.payload, Done(_)) {
            flags |= NLM_F_MULTIPART;
        }
        let header_end = start
            .checked_add(NETLINK_HEADER_LEN)
            .ok_or_else(|| EncodeError::length_overflow("netlink message"))?;
        out.append_zeroed(header_end - start)?;

        match &self.payload {
            Noop => {}
            Done(msg) => msg.emit_nested(out)?,
            Overrun(bytes) => append_bytes(out, bytes),
            Error(msg) => {
                if flags & NLM_F_ACK_TLVS != 0 {
                    msg.validate_original_request_for_extended_ack(
                        self.header.flags & NLM_F_CAPPED != 0,
                    )?;
                }
                msg.emit_nested(out)?
            }
            InnerMessage(msg) => msg.emit_nested(out)?,
        }

        if out.len() < header_end {
            return Err(EncodeError::new(
                EncodeErrorKind::Bug,
                "netlink message payload emitter truncated the buffer below \
                 the netlink header",
            ));
        }

        let total = out.len() - start;
        if total > u32::MAX as usize {
            return Err(EncodeError::message_too_long(
                total,
                u32::MAX as usize,
            ));
        }

        out.patch(start, &(total as u32).to_ne_bytes())?;
        out.patch(start + 4, &message_type.to_ne_bytes())?;
        out.patch(start + 6, &flags.to_ne_bytes())?;
        out.patch(start + 8, &self.header.sequence_number.to_ne_bytes())?;
        out.patch(start + 12, &self.header.port_number.to_ne_bytes())?;
        Ok(())
    }
}

impl<T> From<T> for NetlinkMessage<T>
where
    T: Into<NetlinkPayload<T>>,
{
    fn from(inner_message: T) -> Self {
        NetlinkMessage {
            header: NetlinkHeader::default(),
            payload: inner_message.into(),
        }
    }
}

// test data are using hard coded little endian byte order, not for big-endian
#[cfg(not(target_endian = "big"))]
#[cfg(test)]
mod tests {
    use super::*;

    fn emit<T: Emitable>(value: &T) -> Vec<u8> {
        let mut out = Vec::new();
        value.emit(&mut out).unwrap();
        out
    }

    fn embedded_request(payload: &[u8]) -> Vec<u8> {
        let mut request = vec![0u8; NETLINK_HEADER_LEN];
        let len = (NETLINK_HEADER_LEN + payload.len()) as u32;
        request[..4].copy_from_slice(&len.to_ne_bytes());
        request.extend_from_slice(payload);
        request
    }

    #[derive(Clone, Debug, Default, PartialEq)]
    struct FakeNetlinkInnerMessage;

    impl Emitable for FakeNetlinkInnerMessage {
        fn emit_value(
            &self,
            _out: &mut EmitWriter<'_>,
        ) -> Result<(), EncodeError> {
            unimplemented!("unused by tests")
        }
    }

    impl NetlinkDeserializable for FakeNetlinkInnerMessage {
        fn deserialize(
            _header: &NetlinkHeader,
            _payload: &[u8],
        ) -> Result<Self, DecodeError> {
            unimplemented!("unused by tests")
        }
    }

    impl NetlinkMessagePayload for FakeNetlinkInnerMessage {
        fn message_type(&self) -> u16 {
            unimplemented!("unused by tests")
        }
    }

    // Arbitrary non-reserved message type. These tests fail before the header
    // is written, so the actual value is never observed.
    const TEST_MESSAGE_TYPE: u16 = 0x1234;

    #[derive(Clone, Debug, Default, PartialEq)]
    struct FailingDeserializeMessage;

    impl Emitable for FailingDeserializeMessage {
        fn emit_value(
            &self,
            _out: &mut EmitWriter<'_>,
        ) -> Result<(), EncodeError> {
            Ok(())
        }
    }

    impl NetlinkMessagePayload for FailingDeserializeMessage {
        fn message_type(&self) -> u16 {
            TEST_MESSAGE_TYPE
        }
    }

    impl NetlinkDeserializable for FailingDeserializeMessage {
        fn deserialize(
            _header: &NetlinkHeader,
            _payload: &[u8],
        ) -> Result<Self, DecodeError> {
            Err(DecodeError::new(
                crate::DecodeErrorKind::InvalidValue,
                "boom",
            ))
        }
    }

    #[derive(Clone, Debug, Default, PartialEq)]
    struct FailingInnerMessage;

    impl Emitable for FailingInnerMessage {
        fn emit_value(
            &self,
            out: &mut EmitWriter<'_>,
        ) -> Result<(), EncodeError> {
            out.extend_from_slice(&[1, 2, 3]);
            Err(EncodeError::new(
                EncodeErrorKind::Bug,
                "inner message emission failed",
            ))
        }
    }

    impl NetlinkMessagePayload for FailingInnerMessage {
        fn message_type(&self) -> u16 {
            TEST_MESSAGE_TYPE
        }
    }

    #[derive(Clone, Debug, Default, PartialEq)]
    struct PatchingInnerMessage;

    impl Emitable for PatchingInnerMessage {
        fn emit_value(
            &self,
            out: &mut EmitWriter<'_>,
        ) -> Result<(), EncodeError> {
            out.patch(0, &[0xbb])
        }
    }

    impl NetlinkMessagePayload for PatchingInnerMessage {
        fn message_type(&self) -> u16 {
            TEST_MESSAGE_TYPE
        }
    }

    #[test]
    fn test_done() {
        use crate::ExtendedAckAttribute;

        let header = NetlinkHeader::new(crate::NLM_F_MULTIPART, 0, 0);
        let done_msg = DoneMessage::with_extended_ack(
            0,
            vec![ExtendedAckAttribute::Cookie(vec![6, 7, 8, 9])],
        );
        let mut want = NetlinkMessage::new(
            header,
            NetlinkPayload::<FakeNetlinkInnerMessage>::Done(done_msg.clone()),
        );

        let buf = emit(&want);
        assert_eq!(buf.len(), NETLINK_HEADER_LEN + emit(&done_msg).len());

        let done_buf = DoneBuffer::new(&buf[NETLINK_HEADER_LEN..]).unwrap();
        assert_eq!(done_buf.code(), done_msg.code);
        assert_eq!(
            done_buf.extended_ack(),
            emit(&done_msg.extended_ack).as_slice()
        );

        let got =
            NetlinkMessage::parse(&NetlinkBuffer::new(&buf).unwrap()).unwrap();
        assert_eq!(got.header.flags, NLM_F_ACK_TLVS | crate::NLM_F_MULTIPART);
        want.header.length = buf.len() as u32;
        want.header.message_type = NLMSG_DONE;
        want.header.flags = NLM_F_ACK_TLVS | crate::NLM_F_MULTIPART;
        assert_eq!(got, want);
    }

    #[test]
    fn zero_sized_done_round_trips() {
        let msg = NetlinkMessage::<FakeNetlinkInnerMessage>::new(
            NetlinkHeader::new(crate::NLM_F_MULTIPART, 7, 9),
            NetlinkPayload::Done(DoneMessage::empty()),
        );

        let bytes = emit(&msg);
        assert_eq!(bytes.len(), NETLINK_HEADER_LEN);

        let parsed =
            NetlinkMessage::<FakeNetlinkInnerMessage>::deserialize(&bytes)
                .unwrap();
        match &parsed.payload {
            NetlinkPayload::Done(done) => assert!(!done.has_code()),
            payload => panic!("unexpected payload: {payload:?}"),
        }

        let mut reemitted = Vec::new();
        parsed.emit(&mut reemitted).unwrap();
        assert_eq!(reemitted, bytes);
    }

    #[test]
    fn done_without_multipart_is_inner_message() {
        let header = NetlinkHeader::from_wire(
            (NETLINK_HEADER_LEN + 4) as u32,
            NLMSG_DONE,
            0,
            0,
            0,
        );
        let mut bytes = Vec::new();
        header.emit(&mut bytes).unwrap();
        bytes.extend_from_slice(&[1, 2, 3, 4]);

        let msg = NetlinkMessage::<crate::DefaultMessage>::deserialize(&bytes)
            .unwrap();
        match msg.payload {
            NetlinkPayload::InnerMessage(inner) => {
                assert_eq!(inner.message_type(), NLMSG_DONE);
                assert_eq!(inner.payload(), &[1, 2, 3, 4]);
            }
            payload => panic!("unexpected payload: {payload:?}"),
        }
    }

    #[test]
    fn done_emission_sets_multipart() {
        let msg = NetlinkMessage::<FakeNetlinkInnerMessage>::new(
            NetlinkHeader::default(),
            NetlinkPayload::Done(DoneMessage::new(0)),
        );

        let bytes = emit(&msg);
        let parsed =
            NetlinkMessage::<FakeNetlinkInnerMessage>::deserialize(&bytes)
                .unwrap();
        assert_eq!(
            parsed.header.flags & crate::NLM_F_MULTIPART,
            crate::NLM_F_MULTIPART
        );
        match parsed.payload {
            NetlinkPayload::Done(done) => {
                assert_eq!(done, DoneMessage::new(0));
            }
            payload => panic!("unexpected payload: {payload:?}"),
        }
    }

    #[test]
    fn parse_buffer_accepts_owned_netlink_buffer() {
        let sequence_number = 42;
        let msg = NetlinkMessage::<FakeNetlinkInnerMessage>::new(
            NetlinkHeader {
                sequence_number,
                ..Default::default()
            },
            NetlinkPayload::Noop,
        );
        let bytes = emit(&msg);
        let buffer = NetlinkBuffer::new(bytes.clone()).unwrap();

        let got =
            NetlinkMessage::<FakeNetlinkInnerMessage>::parse_buffer(&buffer)
                .unwrap();
        assert_eq!(got.header.length, bytes.len() as u32);
        assert_eq!(got.header.sequence_number, sequence_number);
        assert_eq!(got.payload, NetlinkPayload::Noop);
    }

    #[test]
    fn done_with_extended_ack_preserves_flags() {
        use crate::{ExtendedAckAttribute, NLM_F_MULTIPART};

        let flags = NLM_F_ACK_TLVS | NLM_F_MULTIPART;
        let done_msg = DoneMessage::with_extended_ack(
            -22,
            vec![ExtendedAckAttribute::Msg("oops".into())],
        );
        let msg = NetlinkMessage::<FakeNetlinkInnerMessage>::new(
            NetlinkHeader {
                flags,
                ..Default::default()
            },
            NetlinkPayload::Done(done_msg.clone()),
        );

        let buf = emit(&msg);
        let got = NetlinkMessage::<FakeNetlinkInnerMessage>::deserialize(&buf)
            .unwrap();
        assert_eq!(got.header.flags, flags);
        assert_eq!(msg.header.flags, flags);
        match got.payload {
            NetlinkPayload::Done(done) => assert_eq!(done, done_msg),
            payload => panic!("unexpected payload: {payload:?}"),
        }
    }

    #[test]
    fn parse_real_nlmon_done_ext_ack_capture() {
        use crate::{NLM_F_ACK_TLVS, NLM_F_MULTIPART};

        // Captured with nlmon while sending an RTM_GETLINK dump request with
        // strict checking enabled and an unsupported ifi_index filter. The
        // kernel replied with NLMSG_DONE carrying NLMSGERR_ATTR_MSG.
        #[rustfmt::skip]
        static PKT: [u8; 76] = [
            0x4c, 0x00, 0x00, 0x00, 0x03, 0x00, 0x02, 0x02,
            0x34, 0x12, 0x00, 0x00, 0x54, 0x64, 0x00, 0x00,
            0xea, 0xff, 0xff, 0xff, 0x38, 0x00, 0x01, 0x00,
            0x46, 0x69, 0x6c, 0x74, 0x65, 0x72, 0x20, 0x62,
            0x79, 0x20, 0x64, 0x65, 0x76, 0x69, 0x63, 0x65,
            0x20, 0x69, 0x6e, 0x64, 0x65, 0x78, 0x20, 0x6e,
            0x6f, 0x74, 0x20, 0x73, 0x75, 0x70, 0x70, 0x6f,
            0x72, 0x74, 0x65, 0x64, 0x20, 0x66, 0x6f, 0x72,
            0x20, 0x6c, 0x69, 0x6e, 0x6b, 0x20, 0x64, 0x75,
            0x6d, 0x70, 0x73, 0x00,
        ];

        let got = NetlinkMessage::<FakeNetlinkInnerMessage>::deserialize(PKT)
            .unwrap();
        assert_eq!(got.header.length, 76);
        assert_eq!(got.header.message_type, NLMSG_DONE);
        assert_eq!(got.header.flags, NLM_F_ACK_TLVS | NLM_F_MULTIPART);
        assert_eq!(got.header.sequence_number, 0x1234);
        assert_eq!(got.header.port_number, 0x6454);

        match &got.payload {
            NetlinkPayload::Done(done) => {
                assert_eq!(done.code, Some(-22));
                assert_eq!(
                    done.extended_ack_message(),
                    Some("Filter by device index not supported for link dumps")
                );
            }
            payload => panic!("unexpected payload: {payload:?}"),
        }

        // Re-emitting the parsed message must reproduce the captured bytes.
        assert_eq!(emit(&got), PKT);
    }

    #[test]
    fn emit_computes_header() {
        let header = NetlinkHeader::new(0x0001, 42, 7);
        let msg = NetlinkMessage::<FakeNetlinkInnerMessage>::new(
            header,
            NetlinkPayload::Noop,
        );

        let buf = emit(&msg);
        let parsed =
            NetlinkHeader::parse(&NetlinkBuffer::new(&buf).unwrap()).unwrap();
        assert_eq!(parsed.length, NETLINK_HEADER_LEN as u32);
        assert_eq!(parsed.message_type, NLMSG_NOOP);
        assert_eq!(parsed.flags, 0x0001);
        assert_eq!(parsed.sequence_number, 42);
        assert_eq!(parsed.port_number, 7);
    }

    #[test]
    fn inner_deserialize_error_keeps_kind_and_context() {
        let msg = NetlinkMessage::<FailingDeserializeMessage>::new(
            NetlinkHeader::default(),
            NetlinkPayload::InnerMessage(FailingDeserializeMessage),
        );
        let buf = emit(&msg);

        let err = NetlinkMessage::<FailingDeserializeMessage>::deserialize(buf)
            .unwrap_err();
        assert_eq!(err.kind(), crate::DecodeErrorKind::InvalidValue);
        let text = err.to_string();
        assert!(text.contains("failed to parse message with type"));
        assert!(text.contains("boom"));
    }

    #[test]
    fn inner_message_error_rolls_back() {
        let msg = NetlinkMessage::<FailingInnerMessage>::new(
            NetlinkHeader::default(),
            NetlinkPayload::InnerMessage(FailingInnerMessage),
        );

        let mut out = vec![0xaa, 0xbb];
        let error = msg.emit(&mut out).unwrap_err();
        assert_eq!(error.kind(), crate::EncodeErrorKind::Bug);
        assert_eq!(out, vec![0xaa, 0xbb]);
    }

    #[test]
    fn inner_message_cannot_patch_message_header() {
        let msg = NetlinkMessage::<PatchingInnerMessage>::new(
            NetlinkHeader::default(),
            NetlinkPayload::InnerMessage(PatchingInnerMessage),
        );

        let mut out = vec![0xaa, 0xbb];
        let error = msg.emit(&mut out).unwrap_err();
        assert_eq!(error.kind(), crate::EncodeErrorKind::Bug);
        assert_eq!(out, vec![0xaa, 0xbb]);
    }

    #[test]
    fn emit_appends_to_existing_buffer() {
        let header = NetlinkHeader {
            length: NETLINK_HEADER_LEN as u32,
            message_type: 1234,
            ..Default::default()
        };
        let msg = NetlinkMessage::<FakeNetlinkInnerMessage>::new(
            header,
            NetlinkPayload::Noop,
        );

        let mut out = vec![0xaa];
        msg.emit(&mut out).unwrap();
        assert_eq!(out[0], 0xaa);
        assert_eq!(&out[1..], emit(&msg));
    }

    #[test]
    fn parse_error_with_extended_ack() {
        use crate::{ExtendedAckAttribute, NLM_F_ACK_TLVS, NLM_F_CAPPED};

        let attributes =
            vec![ExtendedAckAttribute::Msg("bad attribute".into())];
        let mut request = vec![0u8; NETLINK_HEADER_LEN];
        request[..4]
            .copy_from_slice(&(NETLINK_HEADER_LEN as u32).to_ne_bytes());
        let msg = NetlinkMessage::<FakeNetlinkInnerMessage>::new(
            NetlinkHeader {
                flags: NLM_F_ACK_TLVS | NLM_F_CAPPED,
                ..Default::default()
            },
            NetlinkPayload::Error(ErrorMessage {
                code: -22,
                original_request: request,
                extended_ack: attributes.clone(),
            }),
        );

        let buf = emit(&msg);
        let got = NetlinkMessage::<FakeNetlinkInnerMessage>::deserialize(&buf)
            .unwrap();
        assert_eq!(got.header.flags, NLM_F_ACK_TLVS | NLM_F_CAPPED);
        match got.payload {
            NetlinkPayload::Error(error) => {
                assert_eq!(error.extended_ack, attributes);
                assert_eq!(error.extended_ack_message(), Some("bad attribute"));
            }
            payload => panic!("unexpected payload: {payload:?}"),
        }
    }

    #[test]
    fn error_with_extended_ack_sets_ack_tlvs_when_unflagged() {
        use crate::{ExtendedAckAttribute, NLM_F_MULTIPART};

        let request = embedded_request(&[]);
        let attributes =
            vec![ExtendedAckAttribute::Msg("bad attribute".into())];
        let msg = NetlinkMessage::<FakeNetlinkInnerMessage>::new(
            NetlinkHeader {
                flags: NLM_F_MULTIPART,
                ..Default::default()
            },
            NetlinkPayload::Error(ErrorMessage {
                code: -22,
                original_request: request.clone(),
                extended_ack: attributes.clone(),
            }),
        );

        let buf = emit(&msg);
        let got = NetlinkMessage::<FakeNetlinkInnerMessage>::deserialize(&buf)
            .unwrap();
        assert_eq!(got.header.flags, NLM_F_ACK_TLVS | NLM_F_MULTIPART);
        assert_eq!(msg.header.flags, NLM_F_MULTIPART);
        match got.payload {
            NetlinkPayload::Error(error) => {
                assert_eq!(error.original_request, request);
                assert_eq!(error.extended_ack, attributes);
            }
            payload => panic!("unexpected payload: {payload:?}"),
        }
    }

    #[test]
    fn error_with_extended_ack_requires_original_request() {
        use crate::ExtendedAckAttribute;

        let msg = NetlinkMessage::<FakeNetlinkInnerMessage>::new(
            NetlinkHeader::default(),
            NetlinkPayload::Error(ErrorMessage::new(
                -22,
                Vec::new(),
                vec![ExtendedAckAttribute::Msg("oops".into())],
            )),
        );

        let mut out = vec![0xaa];
        let error = msg.emit(&mut out).unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
        assert_eq!(out, vec![0xaa]);
    }

    #[test]
    fn non_capped_error_rejects_header_only_original_request() {
        use crate::ExtendedAckAttribute;

        let mut original_request = embedded_request(&[]);
        original_request[..4].copy_from_slice(&28u32.to_ne_bytes());
        let msg = NetlinkMessage::<FakeNetlinkInnerMessage>::new(
            NetlinkHeader::default(),
            NetlinkPayload::Error(ErrorMessage::new(
                -22,
                original_request,
                vec![ExtendedAckAttribute::Msg("oops".into())],
            )),
        );

        let mut out = Vec::new();
        let error = msg.emit(&mut out).unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
        assert!(out.is_empty());
    }

    #[test]
    fn parse_real_nlmon_ext_ack_capture() {
        use crate::{DefaultNla, ExtendedAckAttribute, NLM_F_ACK_TLVS};

        // Captured with nlmon while sending a generic netlink
        // CTRL_CMD_GETPOLICY request whose CTRL_ATTR_FAMILY_ID attribute had
        // an invalid length (u32 instead of u16). The kernel replied with
        // NLMSGERR_ATTR_MSG, NLMSGERR_ATTR_OFFS and NLMSGERR_ATTR_POLICY.
        #[rustfmt::skip]
        static PKT: [u8; 124] = [
            0x7c, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x02,
            0x2a, 0x00, 0x00, 0x00, 0x97, 0x05, 0x00, 0x00,
            0xea, 0xff, 0xff, 0xff, 0x1c, 0x00, 0x00, 0x00,
            0x10, 0x00, 0x05, 0x03, 0x2a, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x0a, 0x01, 0x00, 0x00,
            0x08, 0x00, 0x01, 0x00, 0x10, 0x00, 0x00, 0x00,
            0x1d, 0x00, 0x01, 0x00, 0x69, 0x6e, 0x76, 0x61,
            0x6c, 0x69, 0x64, 0x20, 0x61, 0x74, 0x74, 0x72,
            0x69, 0x62, 0x75, 0x74, 0x65, 0x20, 0x6c, 0x65,
            0x6e, 0x67, 0x74, 0x68, 0x00, 0x00, 0x00, 0x00,
            0x08, 0x00, 0x02, 0x00, 0x14, 0x00, 0x00, 0x00,
            0x24, 0x00, 0x04, 0x80, 0x0c, 0x00, 0x04, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x0c, 0x00, 0x05, 0x00, 0xff, 0xff, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
            0x03, 0x00, 0x00, 0x00,
        ];

        let expected_request = vec![
            0x1c, 0x00, 0x00, 0x00, 0x10, 0x00, 0x05, 0x03, 0x2a, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x01, 0x00, 0x00, 0x08, 0x00,
            0x01, 0x00, 0x10, 0x00, 0x00, 0x00,
        ];
        let expected_ack = vec![
            ExtendedAckAttribute::Msg("invalid attribute length".into()),
            ExtendedAckAttribute::Offset(20),
            ExtendedAckAttribute::Policy(vec![
                DefaultNla::new(4, vec![0x00; 8]),
                DefaultNla::new(
                    5,
                    vec![0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                ),
                DefaultNla::new(1, vec![0x03, 0x00, 0x00, 0x00]),
            ]),
        ];

        let got = NetlinkMessage::<FakeNetlinkInnerMessage>::deserialize(PKT)
            .unwrap();
        assert_eq!(got.header.length, 124);
        assert_eq!(got.header.message_type, NLMSG_ERROR);
        assert_eq!(got.header.flags, NLM_F_ACK_TLVS);
        assert_eq!(got.header.sequence_number, 42);
        assert_eq!(got.header.port_number, 1431);

        match &got.payload {
            NetlinkPayload::Error(error) => {
                assert_eq!(error.code, -22);
                assert_eq!(error.original_request, expected_request);
                assert_eq!(error.extended_ack, expected_ack);
                assert_eq!(
                    error.extended_ack_message(),
                    Some("invalid attribute length")
                );
            }
            payload => panic!("unexpected payload: {payload:?}"),
        }

        // Re-emitting the parsed message must reproduce the captured bytes.
        assert_eq!(emit(&got), PKT);
    }

    #[test]
    fn test_error() {
        let error_code = -8765;

        let header = NetlinkHeader::default();
        let error_msg = ErrorMessage {
            code: error_code,
            original_request: vec![],
            extended_ack: vec![],
        };
        let mut want = NetlinkMessage::new(
            header,
            NetlinkPayload::<FakeNetlinkInnerMessage>::Error(error_msg.clone()),
        );

        let buf = emit(&want);
        assert_eq!(buf.len(), NETLINK_HEADER_LEN + emit(&error_msg).len());

        let error_buf =
            ErrorBuffer::new(&buf[NETLINK_HEADER_LEN..], 0).unwrap();
        assert_eq!(error_buf.code(), error_msg.code);

        let got =
            NetlinkMessage::parse(&NetlinkBuffer::new(&buf).unwrap()).unwrap();
        want.header.length = buf.len() as u32;
        want.header.message_type = NLMSG_ERROR;
        assert_eq!(got, want);
    }
}
