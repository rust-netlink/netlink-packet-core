// SPDX-License-Identifier: MIT

use crate::{
    append_u16, append_u32, DecodeError, EmitWriter, Emitable, EncodeError,
    NetlinkBuffer, Parseable,
};

/// A Netlink header representation. A netlink header has the following
/// structure:
///
/// ```no_rust
/// 0                8                16              24               32
/// +----------------+----------------+----------------+----------------+
/// |                 packet length (including header)                  |
/// +----------------+----------------+----------------+----------------+
/// |          message type           |              flags              |
/// +----------------+----------------+----------------+----------------+
/// |                           sequence number                         |
/// +----------------+----------------+----------------+----------------+
/// |                   port number (formerly known as PID)             |
/// +----------------+----------------+----------------+----------------+
/// ```
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash, Default)]
#[non_exhaustive]
pub struct NetlinkHeader {
    /// Length of the netlink packet, including the header and the payload
    ///
    /// When a [`NetlinkMessage`](crate::NetlinkMessage) is emitted this field
    /// is not used: the length is computed from the encoded payload and is not
    /// written back into the in-memory header. Emitting a `NetlinkHeader` on
    /// its own writes this value verbatim.
    pub length: u32,

    /// NetlinkMessage type. The meaning of this field depends on the netlink
    /// protocol family in use.
    ///
    /// When a [`NetlinkMessage`](crate::NetlinkMessage) is emitted this field
    /// is not used: the message type is taken from the payload and is not
    /// written back into the in-memory header. Emitting a `NetlinkHeader` on
    /// its own writes this value verbatim.
    pub message_type: u16,

    /// Flags. It should be set to one of the `NLM_F_*` constants.
    pub flags: u16,

    /// Sequence number of the packet
    pub sequence_number: u32,

    /// Port number (usually set to the the process ID)
    pub port_number: u32,
}

impl NetlinkHeader {
    /// Length of the netlink header in bytes.
    pub const LEN: usize = crate::buffer::NETLINK_HEADER_LEN;

    /// Create a header for an outbound
    /// [`NetlinkMessage`](crate::NetlinkMessage).
    ///
    /// `length` and `message_type` are derived from the encoded payload when
    /// the message is emitted, so they are initialized to zero here. Emit the
    /// header on its own only when it was built with
    /// [`NetlinkHeader::from_wire`].
    pub const fn new(
        flags: u16,
        sequence_number: u32,
        port_number: u32,
    ) -> Self {
        Self::from_wire(0, 0, flags, sequence_number, port_number)
    }

    /// Create a netlink header from all of its wire fields.
    ///
    /// Emitting this header directly writes every field verbatim. When the
    /// header is used in a [`NetlinkMessage`](crate::NetlinkMessage), message
    /// emission recomputes `length` and `message_type` from the payload and
    /// leaves this header unchanged.
    pub const fn from_wire(
        length: u32,
        message_type: u16,
        flags: u16,
        sequence_number: u32,
        port_number: u32,
    ) -> Self {
        Self {
            length,
            message_type,
            flags,
            sequence_number,
            port_number,
        }
    }
}

impl Emitable for NetlinkHeader {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32(out, self.length);
        append_u16(out, self.message_type);
        append_u16(out, self.flags);
        append_u32(out, self.sequence_number);
        append_u32(out, self.port_number);
        Ok(())
    }
}

impl<T: AsRef<[u8]>> Parseable<NetlinkBuffer<T>> for NetlinkHeader {
    fn parse(buf: &NetlinkBuffer<T>) -> Result<NetlinkHeader, DecodeError> {
        Ok(NetlinkHeader {
            length: buf.length(),
            message_type: buf.message_type(),
            flags: buf.flags(),
            sequence_number: buf.sequence_number(),
            port_number: buf.port_number(),
        })
    }
}

// test data are using hard coded little endian byte order, not for big-endian
#[cfg(not(target_endian = "big"))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::*;

    // a packet captured with tcpdump that was sent when running `ip link show`
    #[rustfmt::skip]
    static IP_LINK_SHOW_PKT: [u8; 40] = [
        0x28, 0x00, 0x00, 0x00, // length = 40
        0x12, 0x00, // message type = 18 (RTM_GETLINK)
        0x01, 0x03, // flags = Request + Specify Tree Root + Return All Matching
        0x34, 0x0e, 0xf9, 0x5a, // sequence number = 1526271540
        0x00, 0x00, 0x00, 0x00, // port id = 0
        // payload
        0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x1d, 0x00, 0x01, 0x00, 0x00, 0x00];

    const RTM_GETLINK: u16 = 18;

    #[test]
    fn repr_parse() {
        let repr = NetlinkHeader::parse(
            &NetlinkBuffer::new(&IP_LINK_SHOW_PKT[..]).unwrap(),
        )
        .unwrap();
        assert_eq!(repr.length, 40);
        assert_eq!(repr.message_type, RTM_GETLINK);
        assert_eq!(repr.sequence_number, 1_526_271_540);
        assert_eq!(repr.port_number, 0);
        assert_eq!(repr.flags, NLM_F_ROOT | NLM_F_REQUEST | NLM_F_MATCH);
    }

    #[test]
    fn repr_parse_owned_buffer() {
        let repr = NetlinkHeader::parse(
            &NetlinkBuffer::new(IP_LINK_SHOW_PKT.to_vec()).unwrap(),
        )
        .unwrap();
        assert_eq!(repr.length, 40);
        assert_eq!(repr.message_type, RTM_GETLINK);
    }

    #[test]
    fn repr_emit() {
        let repr = NetlinkHeader::from_wire(
            40,
            RTM_GETLINK,
            NLM_F_ROOT | NLM_F_REQUEST | NLM_F_MATCH,
            1_526_271_540,
            0,
        );
        let mut buf = Vec::new();
        repr.emit(&mut buf).unwrap();
        assert_eq!(buf.len(), 16);
        assert_eq!(&buf[..], &IP_LINK_SHOW_PKT[..16]);
    }

    #[test]
    fn new_only_sets_message_metadata() {
        let flags = NLM_F_ROOT | NLM_F_REQUEST | NLM_F_MATCH;
        let repr = NetlinkHeader::new(flags, 1_526_271_540, 7);
        assert_eq!(repr.length, 0);
        assert_eq!(repr.message_type, 0);
        assert_eq!(repr.flags, flags);
        assert_eq!(repr.sequence_number, 1_526_271_540);
        assert_eq!(repr.port_number, 7);
    }
}
