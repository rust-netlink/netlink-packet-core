// SPDX-License-Identifier: MIT

use std::ops::Deref;

use crate::{EncodeError, EncodeErrorKind};

/// An append-only destination for netlink wire bytes.
///
/// This trait lets the `append_*` helpers accept either a plain `Vec<u8>` or
/// an [`EmitWriter`]. Emission implementations should normally use
/// [`EmitWriter`], which prevents shrinking or mutating bytes that were
/// emitted before the current transaction.
pub trait EmitSink {
    /// Append `bytes` to the end of the sink.
    fn append_bytes(&mut self, bytes: &[u8]);

    /// Append one byte to the end of the sink.
    fn append_u8(&mut self, value: u8);
}

impl EmitSink for Vec<u8> {
    #[inline]
    fn append_bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }

    #[inline]
    fn append_u8(&mut self, value: u8) {
        self.push(value);
    }
}

/// A transactional, append-only writer for netlink wire bytes.
///
/// `EmitWriter` wraps a caller-owned `Vec<u8>` without exposing operations
/// that can shrink or overwrite bytes emitted before the current transaction.
/// The only way to change previously written bytes is [`EmitWriter::patch`],
/// which is restricted to the current transaction frame.
///
/// Nested emissions are cheap: the internal transaction frame only records the
/// current length and truncates to it if the nested emission fails. No
/// scratch buffer or byte copy is needed.
///
/// This type deliberately does not implement `DerefMut`.
pub struct EmitWriter<'a> {
    out: &'a mut Vec<u8>,
    frame_start: Option<usize>,
}

impl<'a> EmitWriter<'a> {
    /// Create a writer that appends to `out`.
    #[inline]
    pub fn new(out: &'a mut Vec<u8>) -> Self {
        Self {
            out,
            frame_start: None,
        }
    }

    /// Run an emission transaction.
    ///
    /// If `emit` returns an error, the output is truncated back to its length
    /// at the start of this transaction. Nested transactions are supported
    /// and are O(1); they do not copy existing output.
    ///
    /// The writer does not catch panics. Emission implementations must return
    /// [`EncodeError`] rather than panic on invalid input.
    pub(crate) fn transaction<R>(
        &mut self,
        emit: impl FnOnce(&mut Self) -> Result<R, EncodeError>,
    ) -> Result<R, EncodeError> {
        let start = self.out.len();
        let previous_frame_start = self.frame_start;
        self.frame_start = Some(start);

        let result = emit(self);

        self.frame_start = previous_frame_start;
        if result.is_err() {
            self.out.truncate(start);
        }
        result
    }

    /// Return the current output length.
    #[inline]
    pub fn len(&self) -> usize {
        self.out.len()
    }

    /// Return whether the output is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.out.is_empty()
    }

    /// Return the current output capacity.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.out.capacity()
    }

    #[inline]
    fn try_reserve(&mut self, additional: usize) -> Result<(), EncodeError> {
        self.out.try_reserve(additional).map_err(|_| {
            EncodeError::too_large(format!(
                "cannot reserve {additional} bytes for emission"
            ))
        })
    }

    /// Append bytes to the output.
    #[inline]
    pub fn append(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }

    /// Append bytes to the output.
    ///
    /// This is an alias for [`EmitWriter::append`], provided to make
    /// migration from `Vec<u8>` implementations mechanical.
    #[inline]
    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.append(bytes);
    }

    /// Append one byte to the output.
    #[inline]
    pub fn push(&mut self, value: u8) {
        self.out.push(value);
    }

    /// Append `len` zero bytes.
    ///
    /// Returns [`EncodeError`] if the resulting length overflows or the
    /// allocation cannot be reserved.
    #[inline]
    pub fn append_zeroed(&mut self, len: usize) -> Result<(), EncodeError> {
        let new_len =
            self.out.len().checked_add(len).ok_or_else(|| {
                EncodeError::length_overflow("zeroed emission")
            })?;
        self.try_reserve(len)?;
        self.out.resize(new_len, 0);
        Ok(())
    }

    /// Overwrite bytes in the current transaction frame.
    ///
    /// `at` is an absolute offset into the wrapped `Vec<u8>`. It must be at or
    /// after the start of the current transaction frame, and the patched range
    /// must already exist. This allows NLA headers to be backpatched without
    /// exposing mutable access to bytes emitted by an enclosing frame.
    pub fn patch(
        &mut self,
        at: usize,
        bytes: &[u8],
    ) -> Result<(), EncodeError> {
        let frame_start = self.frame_start.ok_or_else(|| {
            EncodeError::new(
                EncodeErrorKind::Bug,
                "attempted to patch outside an emission transaction",
            )
        })?;

        let end = at.checked_add(bytes.len()).ok_or_else(|| {
            EncodeError::length_overflow("netlink emit patch")
        })?;

        if at < frame_start || end > self.out.len() {
            return Err(EncodeError::new(
                EncodeErrorKind::Bug,
                "emitter patched outside the current emission frame",
            ));
        }

        self.out[at..end].copy_from_slice(bytes);
        Ok(())
    }

    /// Return the emitted bytes as a slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.out
    }
}

impl Deref for EmitWriter<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.out
    }
}

impl AsRef<[u8]> for EmitWriter<'_> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.out
    }
}

impl Extend<u8> for EmitWriter<'_> {
    #[inline]
    fn extend<T: IntoIterator<Item = u8>>(&mut self, iter: T) {
        self.out.extend(iter);
    }
}

impl EmitSink for EmitWriter<'_> {
    #[inline]
    fn append_bytes(&mut self, bytes: &[u8]) {
        self.append(bytes);
    }

    #[inline]
    fn append_u8(&mut self, value: u8) {
        self.push(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transaction_rolls_back_on_error() {
        let mut out = vec![0xaa];
        let mut writer = EmitWriter::new(&mut out);
        let error = writer
            .transaction(|writer| {
                writer.append(&[1, 2, 3]);
                Err::<(), _>(EncodeError::new(
                    EncodeErrorKind::InvalidValue,
                    "emission failed",
                ))
            })
            .unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
        assert_eq!(writer.as_slice(), &[0xaa]);
    }

    #[test]
    fn nested_transaction_rolls_back_only_its_frame() {
        let mut out = Vec::new();
        let mut writer = EmitWriter::new(&mut out);
        writer
            .transaction(|writer| {
                writer.append(&[1]);
                let error = writer
                    .transaction(|writer| {
                        writer.append(&[2, 3]);
                        Err::<(), _>(EncodeError::new(
                            EncodeErrorKind::InvalidValue,
                            "nested failure",
                        ))
                    })
                    .unwrap_err();
                assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
                assert_eq!(writer.as_slice(), &[1]);
                writer.append(&[4]);
                Ok(())
            })
            .unwrap();
        assert_eq!(writer.as_slice(), &[1, 4]);
    }

    #[test]
    fn patch_cannot_modify_an_outer_frame() {
        let mut out = vec![0xaa];
        let mut writer = EmitWriter::new(&mut out);
        writer
            .transaction(|writer| {
                writer.append(&[1, 2]);
                let error = writer.patch(0, &[0xbb]).unwrap_err();
                assert_eq!(error.kind(), EncodeErrorKind::Bug);
                writer.patch(1, &[0xcc]).unwrap();
                Ok(())
            })
            .unwrap();
        assert_eq!(writer.as_slice(), &[0xaa, 0xcc, 0x02]);
    }

    #[test]
    fn patch_requires_a_transaction() {
        let mut out = vec![0xaa];
        let mut writer = EmitWriter::new(&mut out);
        let error = writer.patch(0, &[0xbb]).unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::Bug);
    }

    #[test]
    fn append_zeroed_is_checked() {
        let mut out = vec![0xaa];
        let mut writer = EmitWriter::new(&mut out);
        writer.append_zeroed(3).unwrap();
        assert_eq!(writer.as_slice(), &[0xaa, 0, 0, 0]);

        let error = writer.append_zeroed(usize::MAX).unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::TooLarge);
        assert_eq!(writer.as_slice(), &[0xaa, 0, 0, 0]);
    }

    #[test]
    fn try_reserve_is_fallible() {
        let mut out = Vec::new();
        let mut writer = EmitWriter::new(&mut out);
        let error = writer.try_reserve(usize::MAX).unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::TooLarge);
        assert!(writer.is_empty());
    }
}
