// SPDX-License-Identifier: MIT

use crate::{
    nla::nla_total_size, DecodeError, EmitWriter, EncodeError, EncodeErrorKind,
    NetlinkHeader, NLA_F_NESTED, NLA_F_NET_BYTEORDER, NLA_HEADER_SIZE,
    NLA_MAX_VALUE_LEN, NLA_TYPE_MASK,
};

/// A `NetlinkDeserializable` type can be deserialized from a netlink message
/// header and payload.
///
/// Implementations should return [`DecodeError`] and add context with
/// [`ErrorContext`](crate::ErrorContext) where useful. [`NetlinkMessage`]
/// already adds the message-type context, so implementations should not
/// duplicate it.
///
/// [`NetlinkMessage`]: crate::NetlinkMessage
pub trait NetlinkDeserializable: Sized {
    /// Deserialize the given buffer into `Self`.
    fn deserialize(
        header: &NetlinkHeader,
        payload: &[u8],
    ) -> Result<Self, DecodeError>;
}

/// A type that can be serialized into netlink wire bytes.
///
/// Implementations append to an [`EmitWriter`] and return an
/// [`EncodeError`] instead of panicking. [`Emitable::emit_value`] is the
/// implementation hook. Call [`Emitable::emit`] from outside an emission and
/// [`Emitable::emit_nested`] when composing a child value inside another
/// `emit_value` implementation.
pub trait Emitable {
    /// Append the serialized value through the transactional writer.
    ///
    /// Implementations must only append bytes through the writer. They must
    /// not attempt to patch bytes emitted by an enclosing transaction.
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError>;

    /// Append the serialized value to `out`, rolling back on error.
    ///
    /// This is the public entry point. It creates an [`EmitWriter`] and runs
    /// one transaction. The caller's buffer is not modified if emission
    /// fails.
    fn emit(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut writer = EmitWriter::new(out);
        self.emit_nested(&mut writer)
    }

    /// Append this value inside an existing emission transaction.
    ///
    /// Container implementations must use this method, rather than
    /// [`Emitable::emit`], when emitting child `Emitable` values from their
    /// `emit_value` implementation. Nested transactions only save and restore
    /// the current length; they do not copy or allocate.
    fn emit_nested(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        out.transaction(|out| self.emit_value(out))
    }
}

/// A type that can be the inner payload of a [`NetlinkMessage`].
///
/// This provides the message type needed for the netlink header in addition to
/// the fallible byte emission from [`Emitable`]. Byte serialization itself is
/// handled by [`Emitable`]; this trait only supplies the netlink envelope
/// metadata.
///
/// The special payloads [`Noop`](crate::NetlinkPayload::Noop),
/// [`Done`](crate::NetlinkPayload::Done),
/// [`Error`](crate::NetlinkPayload::Error), and
/// [`Overrun`](crate::NetlinkPayload::Overrun) do not use this trait for their
/// message type;
/// [`NetlinkPayload::message_type`](crate::NetlinkPayload::message_type)
/// returns their reserved message types directly.
///
/// [`NetlinkMessage`]: crate::NetlinkMessage
pub trait NetlinkMessagePayload: Emitable {
    /// Return the netlink message type of this payload.
    fn message_type(&self) -> u16;
}

/// A netlink attribute.
///
/// Implementations append only the attribute *value* to the writer; the
/// provided [`Nla::emit`] method reserves the attribute header, writes the
/// length, type and flag bits, adds alignment padding, and rolls back on
/// error. Implementations must return an [`EncodeError`] instead of panicking
/// on invalid input.
///
/// Implementers should use [`Nla::emit`] or [`Nla::emit_nested`] rather than
/// write the attribute header themselves, so that the length validation and
/// rollback are retained.
pub trait Nla {
    /// Append the attribute value through the transactional writer.
    ///
    /// The value is appended without any NLA header or padding. Child
    /// `Emitable` values must be emitted with [`Emitable::emit_nested`], and
    /// child attributes with [`Nla::emit_nested`]. Implementations must only
    /// append bytes through the writer.
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError>;

    /// Return the raw attribute type word, including flag bits.
    ///
    /// Implementations should include [`NLA_F_NESTED`] and/or
    /// [`NLA_F_NET_BYTEORDER`] when those flags apply. The default
    /// [`Nla::is_nested`] and [`Nla::is_network_byteorder`] methods derive
    /// their results from these bits. Use [`Nla::kind_bare`] when only the
    /// attribute type is needed.
    fn kind(&self) -> u16;

    /// Return the attribute type without flag bits.
    ///
    /// This is equivalent to masking [`Nla::kind`] with [`NLA_TYPE_MASK`].
    #[inline]
    fn kind_bare(&self) -> u16 {
        self.kind() & NLA_TYPE_MASK
    }

    /// Append this attribute, including its header and padding, to `out`.
    ///
    /// This is the public entry point. It creates an [`EmitWriter`] and runs
    /// one transaction.
    fn emit(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut writer = EmitWriter::new(out);
        self.emit_nested(&mut writer)
    }

    /// Append this attribute inside an existing emission transaction.
    ///
    /// Container implementations must use this method when emitting child
    /// attributes from their `emit_value` implementation. The attribute
    /// header is backpatched only inside this transaction frame.
    fn emit_nested(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        out.transaction(|out| {
            let start = out.len();
            let header_end =
                start.checked_add(NLA_HEADER_SIZE).ok_or_else(|| {
                    EncodeError::length_overflow("netlink attribute")
                })?;
            out.append_zeroed(NLA_HEADER_SIZE)?;

            self.emit_value(out)?;

            let value_len =
                out.len().checked_sub(header_end).ok_or_else(|| {
                    EncodeError::new(
                        EncodeErrorKind::Bug,
                        "netlink attribute value emitter truncated the buffer \
                         below the attribute header",
                    )
                })?;
            let total_len = nla_total_size(value_len).map_err(|_| {
                EncodeError::nla_value_too_long(
                    self.kind_bare(),
                    value_len,
                    NLA_MAX_VALUE_LEN,
                )
            })?;
            let end = start.checked_add(total_len).ok_or_else(|| {
                EncodeError::length_overflow("netlink attribute")
            })?;
            if out.len() < end {
                out.append_zeroed(end - out.len())?;
            }

            // NOTE: `nla_total_size(value_len)` returned `Ok` above, which
            // bounds `value_len` to `NLA_MAX_VALUE_LEN`, so this addition and
            // the `u16` cast below cannot overflow.
            let nla_len = NLA_HEADER_SIZE + value_len;
            let mut attr_type = self.kind_bare();
            if self.is_network_byteorder() {
                attr_type |= NLA_F_NET_BYTEORDER;
            }
            if self.is_nested() {
                attr_type |= NLA_F_NESTED;
            }
            out.patch(start, &(nla_len as u16).to_ne_bytes())?;
            out.patch(start + 2, &attr_type.to_ne_bytes())?;
            Ok(())
        })
    }

    /// Return whether this attribute should have [`NLA_F_NESTED`] set.
    ///
    /// The default implementation derives the flag from [`Nla::kind`].
    /// Implementations may override this method when they track the flag
    /// separately from the raw type word.
    #[inline]
    fn is_nested(&self) -> bool {
        (self.kind() & NLA_F_NESTED) != 0
    }

    /// Return whether this attribute should have [`NLA_F_NET_BYTEORDER`] set.
    ///
    /// The default implementation derives the flag from [`Nla::kind`].
    /// Implementations may override this method when they track the flag
    /// separately from the raw type word.
    #[inline]
    fn is_network_byteorder(&self) -> bool {
        (self.kind() & NLA_F_NET_BYTEORDER) != 0
    }
}

/// A `Parseable` type can be used to deserialize data from the type `T` for
/// which it is implemented.
///
/// The conventional input types are:
///
/// - [`NlaBuffer<'a>`](crate::NlaBuffer): parse one netlink attribute,
///   including its header. Container attributes expose their children through
///   [`NlaBuffer::nlas`](crate::NlaBuffer::nlas).
/// - `[u8]`: parse a raw payload, such as a netlink message body or a value
///   that is not wrapped in an [`NlaBuffer`](crate::NlaBuffer).
///
/// `Vec<T>` also implements `Parseable` for both input types, parsing each
/// child attribute as `T`. This avoids per-protocol list wrapper types.
pub trait Parseable<T>
where
    Self: Sized,
    T: ?Sized,
{
    /// Deserialize the current type.
    fn parse(buf: &T) -> Result<Self, DecodeError>;
}

/// A `Parseable` type can be used to deserialize data from the type `T` for
/// which it is implemented.
pub trait ParseableParametrized<T, P>
where
    Self: Sized,
    T: ?Sized,
{
    /// Deserialize the current type.
    fn parse_with_param(buf: &T, params: P) -> Result<Self, DecodeError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PatchingEmitter;

    impl Emitable for PatchingEmitter {
        fn emit_value(
            &self,
            out: &mut EmitWriter<'_>,
        ) -> Result<(), EncodeError> {
            out.patch(0, &[0xbb])
        }
    }

    #[test]
    fn emit_value_cannot_patch_an_outer_frame() {
        let mut out = vec![0xaa];
        let error = PatchingEmitter.emit(&mut out).unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::Bug);
        assert_eq!(out, vec![0xaa]);
    }

    #[test]
    fn emit_appends_to_existing_buffer() {
        struct AppendingEmitter;

        impl Emitable for AppendingEmitter {
            fn emit_value(
                &self,
                out: &mut EmitWriter<'_>,
            ) -> Result<(), EncodeError> {
                out.append(&[0xbb, 0xcc]);
                Ok(())
            }
        }

        let mut out = vec![0xaa];
        AppendingEmitter.emit(&mut out).unwrap();
        assert_eq!(out, vec![0xaa, 0xbb, 0xcc]);
    }
}
