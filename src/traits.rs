// SPDX-License-Identifier: MIT

use std::cell::RefCell;

use crate::{
    nla_total_size, DecodeError, EncodeError, EncodeErrorKind, NetlinkHeader,
    NLA_F_NESTED, NLA_F_NET_BYTEORDER, NLA_HEADER_SIZE, NLA_MAX_VALUE_LEN,
    NLA_TYPE_MASK,
};

thread_local! {
    static EMIT_SCRATCH: RefCell<Vec<Vec<u8>>> =
        const { RefCell::new(Vec::new()) };
}

/// Run `emit`, restoring `out` to its original length on error.
///
/// This rollback implementation is used by [`Nla::emit`]. It intentionally
/// does not handle panics.
fn emit_with_rollback<F>(out: &mut Vec<u8>, emit: F) -> Result<(), EncodeError>
where
    F: FnOnce(&mut Vec<u8>) -> Result<(), EncodeError>,
{
    let start = out.len();
    let result = emit(out);
    if result.is_err() {
        out.truncate(start);
    }
    result
}

fn with_emit_scratch<R>(emit: impl FnOnce(&mut Vec<u8>) -> R) -> R {
    let mut scratch = EMIT_SCRATCH
        .with(|pool| pool.borrow_mut().pop())
        .unwrap_or_default();
    scratch.clear();
    let result = emit(&mut scratch);
    scratch.clear();
    EMIT_SCRATCH.with(|pool| pool.borrow_mut().push(scratch));
    result
}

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
/// Implementations append to an existing [`Vec<u8>`] and return an
/// [`EncodeError`] instead of panicking. [`Emitable::emit_value`] is the raw
/// implementation hook: it only appends bytes and does not handle rollback.
/// Call [`Emitable::emit`] to append a value transactionally.
pub trait Emitable {
    /// Append the serialized value to `out`.
    ///
    /// Implementations must only append bytes. They must not truncate or
    /// overwrite bytes that were already present in `out`.
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError>;

    /// Append the serialized value to `out`, rolling back on error.
    ///
    /// Emission is performed in a private scratch buffer and appended to
    /// `out` only after [`Emitable::emit_value`] succeeds. This keeps `out`
    /// unchanged when emission fails, even if an implementation violates the
    /// append-only requirement of `emit_value`.
    fn emit(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        with_emit_scratch(|scratch| {
            self.emit_value(scratch)?;
            out.extend_from_slice(scratch);
            Ok(())
        })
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
/// Implementations append only the attribute *value* to `out`; the provided
/// [`Nla::emit`] method reserves the attribute header, writes the length,
/// type and flag bits, adds alignment padding, and rolls back on error.
/// Implementations must return an [`EncodeError`] instead of panicking on
/// invalid input.
///
/// Implementers should use [`Nla::emit`] rather than write the attribute
/// header themselves, so that the length validation and rollback are
/// retained. [`Nla::emit`] rolls back `out` on error; as long as
/// [`Nla::emit_value`] only appends, a failed emission leaves `out` in its
/// original state.
pub trait Nla {
    /// Append the attribute value to `out`.
    ///
    /// The value is appended without any NLA header or padding. Nested
    /// attributes should be appended with [`Emitable::emit`]. Implementations
    /// must only append bytes: they must not truncate or overwrite bytes
    /// already present in `out`. Rollback on error is handled by
    /// [`Nla::emit`], so `emit_value` implementations do not need to
    /// restore `out` themselves.
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError>;

    /// Return the attribute type word.
    ///
    /// Implementations should include the [`NLA_F_NESTED`] and/or
    /// [`NLA_F_NET_BYTEORDER`] flag bits when those flags apply.
    /// [`Nla::is_nested`] and [`Nla::is_network_byteorder`] derive their
    /// default results from these bits, and [`Nla::emit`] re-adds them to
    /// the emitted type field.
    ///
    /// Implementations that prefer to return only the attribute type may
    /// override those flag methods instead. Callers that need the bare
    /// attribute type can mask the result with
    /// [`NLA_TYPE_MASK`](crate::NLA_TYPE_MASK).
    fn kind(&self) -> u16;

    /// Append this attribute, including its header and padding, to `out`.
    ///
    /// This validates the 16-bit attribute length and restores `out` to its
    /// original length on error. Implementations that override this method
    /// must keep equivalent validation and rollback behavior.
    fn emit(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let start = out.len();

        emit_with_rollback(out, |out| {
            let header_end =
                start.checked_add(NLA_HEADER_SIZE).ok_or_else(|| {
                    EncodeError::length_overflow("netlink attribute")
                })?;
            out.resize(header_end, 0);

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
                    self.kind(),
                    value_len,
                    NLA_MAX_VALUE_LEN,
                )
            })?;
            let end = start.checked_add(total_len).ok_or_else(|| {
                EncodeError::length_overflow("netlink attribute")
            })?;
            out.resize(end, 0);

            // NOTE: `nla_total_size(value_len)` returned `Ok` above, which
            // bounds `value_len` to `NLA_MAX_VALUE_LEN`, so this addition and
            // the `u16` cast below cannot overflow.
            let nla_len = NLA_HEADER_SIZE + value_len;
            let kind = self.kind();
            let mut attr_type = kind & NLA_TYPE_MASK;
            if self.is_network_byteorder() {
                attr_type |= NLA_F_NET_BYTEORDER;
            }
            if self.is_nested() {
                attr_type |= NLA_F_NESTED;
            }
            out[start..start + 2]
                .copy_from_slice(&(nla_len as u16).to_ne_bytes());
            out[start + 2..header_end]
                .copy_from_slice(&attr_type.to_ne_bytes());
            Ok(())
        })
    }

    /// Return whether this attribute should have [`NLA_F_NESTED`] set.
    ///
    /// The default implementation derives the flag from [`Nla::kind`].
    /// Implementations should normally return the flag bit from
    /// [`Nla::kind`]; they may instead override this method when they keep
    /// [`Nla::kind`] as the bare attribute type.
    #[inline]
    fn is_nested(&self) -> bool {
        (self.kind() & NLA_F_NESTED) != 0
    }

    /// Return whether this attribute should have [`NLA_F_NET_BYTEORDER`] set.
    ///
    /// The default implementation derives the flag from [`Nla::kind`].
    /// Implementations should normally return the flag bit from
    /// [`Nla::kind`]; they may instead override this method when they keep
    /// [`Nla::kind`] as the bare attribute type.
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

    struct ClearingEmitter;

    impl Emitable for ClearingEmitter {
        fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
            out.clear();
            Ok(())
        }
    }

    #[test]
    fn emit_value_cannot_truncate_existing_buffer() {
        let mut out = vec![0xaa];
        ClearingEmitter.emit(&mut out).unwrap();
        assert_eq!(out, vec![0xaa]);
    }

    #[test]
    fn emit_with_rollback_preserves_existing_prefix() {
        let mut out = vec![0xaa];
        let error = emit_with_rollback(&mut out, |out| {
            out.extend_from_slice(&[1, 2, 3]);
            Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "emission failed",
            ))
        })
        .unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
        assert_eq!(out, vec![0xaa]);

        emit_with_rollback(&mut out, |out| {
            out.push(0xbb);
            Ok(())
        })
        .unwrap();
        assert_eq!(out, vec![0xaa, 0xbb]);
    }
}
