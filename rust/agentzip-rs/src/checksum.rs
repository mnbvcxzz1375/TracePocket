use crate::format::Bitstream;

/// Verify global integrity of the bitstream.
/// v0.2 format: footer is 32 bytes at the end of the file.
/// For now, we verify that the footer offsets are consistent.
pub fn verify_global(bitstream: &Bitstream) -> bool {
    let data = bitstream.raw_data();
    if data.len() < 32 {
        return false;
    }
    // Footer is the last 32 bytes
    let footer = &bitstream.footer;
    let file_len = data.len() as u64;
    // Basic sanity: all offsets should be within the file
    if footer.segment_directory_offset >= file_len || footer.metadata_index_offset >= file_len {
        return false;
    }
    true
}
