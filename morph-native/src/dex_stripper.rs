use std::collections::{HashMap, HashSet};
use std::fmt;
use std::ops::Range;

const DEX_HEADER_SIZE: usize = 0x70;
const DEX_ENDIAN_CONSTANT: u32 = 0x1234_5678;
const CLASS_DEF_ITEM_SIZE: usize = 32;
/// Offset of `class_data_off` inside a `class_def_item`.
const CLASS_DATA_OFF_FIELD: usize = 24;
const MAP_ITEM_SIZE: usize = 12;
const TYPE_CLASS_DEF_ITEM: u16 = 0x0006;
const TYPE_CLASS_DATA_ITEM: u16 = 0x2000;
const TYPE_HIDDENAPI_CLASS_DATA_ITEM: u16 = 0xF000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DexStripError {
    InvalidHeader(String),
    OutOfBounds(String),
    InvalidFormat(String),
}

impl fmt::Display for DexStripError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DexStripError::InvalidHeader(msg) => write!(f, "Invalid DEX header: {msg}"),
            DexStripError::OutOfBounds(msg) => write!(f, "DEX bounds violation: {msg}"),
            DexStripError::InvalidFormat(msg) => write!(f, "Invalid DEX format: {msg}"),
        }
    }
}

impl std::error::Error for DexStripError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DexStripStats {
    pub original_class_count: u32,
    pub stripped_class_count: u32,
    pub remaining_class_count: u32,
}

/// Strips matching `class_def_item` entries in-place from a DEX v35 to v40 buffer.
///
/// `class_defs` and the packed `class_data_item` section are both compacted: ART rejects a DEX that
/// still holds a non-empty `class_data_item` without a declaring class. The header counts,
/// `map_list`, SHA-1 signature, and Adler-32 checksum are updated to match. Every other section
/// keeps its offset, and an error leaves the buffer untouched.
pub fn strip_dex_classes_in_place(
    dex: &mut [u8],
    descriptors_to_strip: &HashSet<&[u8]>,
) -> Result<DexStripStats, DexStripError> {
    if dex.len() < DEX_HEADER_SIZE {
        return Err(DexStripError::InvalidHeader(format!(
            "buffer too small ({} bytes, minimum {DEX_HEADER_SIZE})",
            dex.len()
        )));
    }

    validate_dex_magic(&dex[0..8])?;

    let file_size = read_u32_le(dex, 32)? as usize;
    if file_size != dex.len() {
        return Err(DexStripError::InvalidHeader(format!(
            "file_size field ({file_size}) does not match buffer length ({})",
            dex.len()
        )));
    }

    let header_size = read_u32_le(dex, 36)? as usize;
    if header_size != DEX_HEADER_SIZE {
        return Err(DexStripError::InvalidHeader(format!(
            "unexpected header_size 0x{header_size:x} (expected 0x{DEX_HEADER_SIZE:x})"
        )));
    }

    let endian_tag = read_u32_le(dex, 40)?;
    if endian_tag != DEX_ENDIAN_CONSTANT {
        return Err(DexStripError::InvalidHeader(format!(
            "unsupported endian_tag 0x{endian_tag:08x} (expected 0x{DEX_ENDIAN_CONSTANT:08x})"
        )));
    }

    let map_off = read_u32_le(dex, 52)? as usize;
    let string_ids_size = read_u32_le(dex, 56)? as usize;
    let string_ids_off = read_u32_le(dex, 60)? as usize;
    let type_ids_size = read_u32_le(dex, 64)? as usize;
    let type_ids_off = read_u32_le(dex, 68)? as usize;
    let class_defs_size = read_u32_le(dex, 96)? as usize;
    let class_defs_off = read_u32_le(dex, 100)? as usize;

    check_table_bounds(dex.len(), string_ids_off, string_ids_size, 4, "string_ids")?;
    check_table_bounds(dex.len(), type_ids_off, type_ids_size, 4, "type_ids")?;
    check_table_bounds(
        dex.len(),
        class_defs_off,
        class_defs_size,
        CLASS_DEF_ITEM_SIZE,
        "class_defs",
    )?;

    if class_defs_size == 0 || descriptors_to_strip.is_empty() {
        recompute_sha1_and_adler32(dex);
        return Ok(DexStripStats {
            original_class_count: class_defs_size as u32,
            stripped_class_count: 0,
            remaining_class_count: class_defs_size as u32,
        });
    }

    // First pass: decide which class_def entries to keep (borrowing dex immutably).
    let mut keep_flags = Vec::with_capacity(class_defs_size);
    for i in 0..class_defs_size {
        let item_off = class_defs_off + i * CLASS_DEF_ITEM_SIZE;
        let class_idx = read_u32_le(dex, item_off)? as usize;
        if class_idx >= type_ids_size {
            return Err(DexStripError::OutOfBounds(format!(
                "class_defs[{i}].class_idx ({class_idx}) >= type_ids_size ({type_ids_size})"
            )));
        }

        let descriptor_idx = read_u32_le(dex, type_ids_off + class_idx * 4)? as usize;
        if descriptor_idx >= string_ids_size {
            return Err(DexStripError::OutOfBounds(format!(
                "type_ids[{class_idx}].descriptor_idx ({descriptor_idx}) >= string_ids_size ({string_ids_size})"
            )));
        }

        let string_data_off = read_u32_le(dex, string_ids_off + descriptor_idx * 4)? as usize;
        let descriptor = read_dex_string(dex, string_data_off)?;
        keep_flags.push(!descriptors_to_strip.contains(descriptor));
    }

    let kept_count = keep_flags.iter().filter(|&&keep| keep).count();
    let stripped_count = class_defs_size - kept_count;
    if stripped_count > 0 {
        // Everything that can fail happens before the first write.
        let mut map = read_map_list(dex, map_off)?;
        let map_size = map.len();
        let class_data = plan_class_data(dex, &map, class_defs_off, &keep_flags)?;

        let relocated = compact_class_data(dex, &class_data);
        let mut next = 0;
        for (i, &keep) in keep_flags.iter().enumerate() {
            if !keep {
                continue;
            }
            let src = class_defs_off + i * CLASS_DEF_ITEM_SIZE;
            let dst = class_defs_off + next * CLASS_DEF_ITEM_SIZE;
            dex.copy_within(src..src + CLASS_DEF_ITEM_SIZE, dst);
            let data_off = read_u32_le(dex, dst + CLASS_DATA_OFF_FIELD)?;
            if let Some(&new_off) = relocated.get(&data_off) {
                write_u32_le(dex, dst + CLASS_DATA_OFF_FIELD, new_off);
            }
            next += 1;
        }
        // ART requires zero padding between sections.
        dex[class_defs_off + kept_count * CLASS_DEF_ITEM_SIZE
            ..class_defs_off + class_defs_size * CLASS_DEF_ITEM_SIZE]
            .fill(0);

        write_u32_le(dex, 96, kept_count as u32);
        if kept_count == 0 {
            write_u32_le(dex, 100, 0);
        }

        for item in &mut map {
            match item.kind {
                TYPE_CLASS_DEF_ITEM => item.size = kept_count as u32,
                TYPE_CLASS_DATA_ITEM => item.size = class_data.kept.len() as u32,
                _ => {}
            }
        }
        // An empty section must not be listed at all.
        map.retain(|item| item.size > 0);
        write_map_list(dex, map_off, map_size, &map);
    }

    recompute_sha1_and_adler32(dex);

    Ok(DexStripStats {
        original_class_count: class_defs_size as u32,
        stripped_class_count: stripped_count as u32,
        remaining_class_count: kept_count as u32,
    })
}

fn validate_dex_magic(magic: &[u8]) -> Result<(), DexStripError> {
    if magic.len() != 8 || &magic[0..4] != b"dex\n" || magic[7] != 0 {
        return Err(DexStripError::InvalidHeader(
            "invalid DEX magic prefix".to_string(),
        ));
    }
    let version = &magic[4..7];
    if !matches!(version, b"035" | b"036" | b"037" | b"038" | b"039" | b"040") {
        return Err(DexStripError::InvalidHeader(format!(
            "unsupported DEX version {:?} (supported: 035..040)",
            String::from_utf8_lossy(version)
        )));
    }
    Ok(())
}

fn check_table_bounds(
    buf_len: usize,
    offset: usize,
    count: usize,
    item_size: usize,
    name: &str,
) -> Result<(), DexStripError> {
    if count == 0 {
        return Ok(());
    }
    if offset < DEX_HEADER_SIZE {
        return Err(DexStripError::OutOfBounds(format!(
            "{name}_off (0x{offset:x}) overlaps DEX header"
        )));
    }
    let total_bytes = count
        .checked_mul(item_size)
        .ok_or_else(|| DexStripError::OutOfBounds(format!("{name} byte size overflow")))?;
    let end = offset
        .checked_add(total_bytes)
        .ok_or_else(|| DexStripError::OutOfBounds(format!("{name} end offset overflow")))?;
    if end > buf_len {
        return Err(DexStripError::OutOfBounds(format!(
            "{name} table [0x{offset:x}..0x{end:x}] exceeds buffer length 0x{buf_len:x}"
        )));
    }
    Ok(())
}

fn read_dex_string(dex: &[u8], offset: usize) -> Result<&[u8], DexStripError> {
    let mut pos = offset;
    read_uleb128(dex, &mut pos)?; // utf16_size

    let str_start = pos;
    while pos < dex.len() && dex[pos] != 0 {
        pos += 1;
    }
    if pos >= dex.len() {
        return Err(DexStripError::OutOfBounds(
            "unterminated MUTF-8 string in string_data_item".to_string(),
        ));
    }

    // Nama kelas DEX memakai MUTF-8, jadi bandingkan byte mentah dan jangan paksa ke UTF-8.
    Ok(&dex[str_start..pos])
}

struct MapItem {
    kind: u16,
    size: u32,
    offset: u32,
}

fn read_map_list(dex: &[u8], map_off: usize) -> Result<Vec<MapItem>, DexStripError> {
    if map_off < DEX_HEADER_SIZE {
        return Err(DexStripError::OutOfBounds(format!(
            "map_off 0x{map_off:x} overlaps DEX header"
        )));
    }
    let map_size = read_u32_le(dex, map_off)? as usize;
    check_table_bounds(dex.len(), map_off + 4, map_size, MAP_ITEM_SIZE, "map_list")?;

    let mut items = Vec::with_capacity(map_size);
    for i in 0..map_size {
        let item_off = map_off + 4 + i * MAP_ITEM_SIZE;
        items.push(MapItem {
            kind: read_u16_le(dex, item_off)?,
            size: read_u32_le(dex, item_off + 4)?,
            offset: read_u32_le(dex, item_off + 8)?,
        });
    }
    // hiddenapi_class_data_item is indexed by class_def position, so compaction would silently
    // attach the flags to the wrong classes.
    if items
        .iter()
        .any(|item| item.kind == TYPE_HIDDENAPI_CLASS_DATA_ITEM)
    {
        return Err(DexStripError::InvalidFormat(
            "hiddenapi_class_data_item is not supported".to_string(),
        ));
    }
    if !items.iter().any(|item| item.kind == TYPE_CLASS_DEF_ITEM) {
        return Err(DexStripError::InvalidFormat(
            "map_list has no class_def_item section".to_string(),
        ));
    }
    Ok(items)
}

fn write_map_list(dex: &mut [u8], map_off: usize, original_size: usize, items: &[MapItem]) {
    let items_off = map_off + 4;
    dex[items_off..items_off + original_size * MAP_ITEM_SIZE].fill(0);
    write_u32_le(dex, map_off, items.len() as u32);
    for (i, item) in items.iter().enumerate() {
        let item_off = items_off + i * MAP_ITEM_SIZE;
        dex[item_off..item_off + 2].copy_from_slice(&item.kind.to_le_bytes());
        write_u32_le(dex, item_off + 4, item.size);
        write_u32_le(dex, item_off + 8, item.offset);
    }
}

/// Byte ranges of the `class_data_item`s that survive, in file order.
struct ClassDataPlan {
    section: Range<usize>,
    kept: Vec<Range<usize>>,
}

fn plan_class_data(
    dex: &[u8],
    map: &[MapItem],
    class_defs_off: usize,
    keep_flags: &[bool],
) -> Result<ClassDataPlan, DexStripError> {
    let mut kept_offsets = HashSet::new();
    let mut stripped_offsets = HashSet::new();
    for (i, &keep) in keep_flags.iter().enumerate() {
        let field = class_defs_off + i * CLASS_DEF_ITEM_SIZE + CLASS_DATA_OFF_FIELD;
        let data_off = read_u32_le(dex, field)? as usize;
        if data_off == 0 {
            continue;
        }
        if keep {
            kept_offsets.insert(data_off);
        } else {
            stripped_offsets.insert(data_off);
        }
    }

    let (count, start) = map
        .iter()
        .find(|item| item.kind == TYPE_CLASS_DATA_ITEM)
        .map_or((0, 0), |item| (item.size, item.offset as usize));
    let mut kept = Vec::new();
    let mut found = HashSet::new();
    let mut offset = start;
    for _ in 0..count {
        let end = class_data_item_end(dex, offset)?;
        found.insert(offset);
        if kept_offsets.contains(&offset) || !stripped_offsets.contains(&offset) {
            kept.push(offset..end);
        }
        offset = end;
    }
    if let Some(missing) = kept_offsets
        .union(&stripped_offsets)
        .find(|off| !found.contains(off))
    {
        return Err(DexStripError::InvalidFormat(format!(
            "class_data_off 0x{missing:x} is not an item of the class_data_item section"
        )));
    }
    Ok(ClassDataPlan {
        section: start..offset,
        kept,
    })
}

/// Packs the surviving items and returns the old to new offset of each one.
fn compact_class_data(dex: &mut [u8], plan: &ClassDataPlan) -> HashMap<u32, u32> {
    let mut relocated = HashMap::with_capacity(plan.kept.len());
    let mut cursor = plan.section.start;
    for item in &plan.kept {
        dex.copy_within(item.clone(), cursor);
        relocated.insert(item.start as u32, cursor as u32);
        cursor += item.len();
    }
    dex[cursor..plan.section.end].fill(0);
    relocated
}

fn class_data_item_end(dex: &[u8], offset: usize) -> Result<usize, DexStripError> {
    let mut pos = offset;
    let mut counts = [0u64; 4];
    for count in &mut counts {
        *count = u64::from(read_uleb128(dex, &mut pos)?);
    }
    let [static_fields, instance_fields, direct_methods, virtual_methods] = counts;
    // encoded_field holds two ULEB128 values, encoded_method three.
    let values = (static_fields + instance_fields) * 2 + (direct_methods + virtual_methods) * 3;
    for _ in 0..values {
        read_uleb128(dex, &mut pos)?;
    }
    Ok(pos)
}

fn read_uleb128(dex: &[u8], pos: &mut usize) -> Result<u32, DexStripError> {
    let mut value = 0u32;
    for shift in (0..35).step_by(7) {
        let byte = *dex.get(*pos).ok_or_else(|| {
            DexStripError::OutOfBounds(format!("truncated ULEB128 at 0x{:x}", *pos))
        })?;
        *pos += 1;
        value |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(DexStripError::InvalidFormat(
        "malformed ULEB128 (>5 bytes)".to_string(),
    ))
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, DexStripError> {
    if offset + 2 > buf.len() {
        return Err(DexStripError::OutOfBounds(format!(
            "u16 read at 0x{offset:x} out of bounds"
        )));
    }
    Ok(u16::from_le_bytes([buf[offset], buf[offset + 1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, DexStripError> {
    if offset + 4 > buf.len() {
        return Err(DexStripError::OutOfBounds(format!(
            "u32 read at 0x{offset:x} out of bounds"
        )));
    }
    Ok(u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ]))
}

fn write_u32_le(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// Recomputes DEX SHA-1 (offset 32..end -> offset 12..32) and Adler-32 (offset 12..end -> offset 8..12).
pub fn recompute_sha1_and_adler32(dex: &mut [u8]) {
    let sha1 = compute_sha1(&dex[32..]);
    dex[12..32].copy_from_slice(&sha1);
    let adler = compute_adler32(&dex[12..]);
    dex[8..12].copy_from_slice(&adler.to_le_bytes());
}

/// RFC 1950 Adler-32 checksum.
pub fn compute_adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    // Process in chunks of 5552 bytes to defer modulo without u32 overflow.
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }
    (s2 << 16) | s1
}

/// FIPS 180-4 SHA-1 digest (used solely for the DEX header integrity field, not cryptographic security).
pub fn compute_sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut chunks = data.chunks_exact(64);
    for block in &mut chunks {
        sha1_compress(&mut h0, &mut h1, &mut h2, &mut h3, &mut h4, block);
    }

    let rem = chunks.remainder();
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;

    let total_tail_len = if rem.len() < 56 { 64 } else { 128 };
    tail[total_tail_len - 8..total_tail_len].copy_from_slice(&bit_len.to_be_bytes());

    for block in tail[..total_tail_len].chunks_exact(64) {
        sha1_compress(&mut h0, &mut h1, &mut h2, &mut h3, &mut h4, block);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[inline]
fn sha1_compress(
    h0: &mut u32,
    h1: &mut u32,
    h2: &mut u32,
    h3: &mut u32,
    h4: &mut u32,
    block: &[u8],
) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        let base = i * 4;
        w[i] = u32::from_be_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
        ]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let (mut a, mut b, mut c, mut d, mut e) = (*h0, *h1, *h2, *h3, *h4);
    for (i, &wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
            _ => (b ^ c ^ d, 0xCA62_C1D6),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    *h0 = h0.wrapping_add(a);
    *h1 = h1.wrapping_add(b);
    *h2 = h2.wrapping_add(c);
    *h3 = h3.wrapping_add(d);
    *h4 = h4.wrapping_add(e);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn targets<'a>(descriptors: &[&'a str]) -> HashSet<&'a [u8]> {
        descriptors.iter().map(|d| d.as_bytes()).collect()
    }

    fn build_synthetic_dex(version: &[u8; 3], descriptors: &[&str]) -> Vec<u8> {
        let n = descriptors.len();
        let string_ids_off = DEX_HEADER_SIZE;
        let type_ids_off = string_ids_off + n * 4;
        let class_defs_off = type_ids_off + n * 4;
        let data_start = class_defs_off + n * CLASS_DEF_ITEM_SIZE;

        let mut string_data = Vec::new();
        let mut string_offsets = Vec::with_capacity(n);
        for desc in descriptors {
            string_offsets.push(data_start + string_data.len());
            // ULEB128 length (ASCII descriptors < 128 bytes)
            string_data.push(desc.len() as u8);
            string_data.extend_from_slice(desc.as_bytes());
            string_data.push(0);
        }
        // Align map_off to 4 bytes.
        while (data_start + string_data.len()) % 4 != 0 {
            string_data.push(0);
        }
        let map_off = data_start + string_data.len();

        // Map list: HEADER_ITEM (0x0000), STRING_ID_ITEM (0x0001), TYPE_ID_ITEM (0x0002),
        // CLASS_DEF_ITEM (0x0006), MAP_LIST (0x1000)
        let mut map_items: Vec<(u16, u32, u32)> = vec![(0x0000, 1, 0)];
        if n > 0 {
            map_items.push((0x0001, n as u32, string_ids_off as u32));
            map_items.push((0x0002, n as u32, type_ids_off as u32));
            map_items.push((TYPE_CLASS_DEF_ITEM, n as u32, class_defs_off as u32));
        }
        map_items.push((0x1000, 1, map_off as u32));

        let total_size = map_off + 4 + map_items.len() * MAP_ITEM_SIZE;
        let mut dex = vec![0u8; total_size];

        // Header
        dex[0..4].copy_from_slice(b"dex\n");
        dex[4..7].copy_from_slice(version);
        dex[7] = 0;
        write_u32_le(&mut dex, 32, total_size as u32);
        write_u32_le(&mut dex, 36, DEX_HEADER_SIZE as u32);
        write_u32_le(&mut dex, 40, DEX_ENDIAN_CONSTANT);
        write_u32_le(&mut dex, 52, map_off as u32);
        write_u32_le(&mut dex, 56, n as u32);
        write_u32_le(&mut dex, 60, if n > 0 { string_ids_off as u32 } else { 0 });
        write_u32_le(&mut dex, 64, n as u32);
        write_u32_le(&mut dex, 68, if n > 0 { type_ids_off as u32 } else { 0 });
        write_u32_le(&mut dex, 96, n as u32);
        write_u32_le(&mut dex, 100, if n > 0 { class_defs_off as u32 } else { 0 });

        for (i, &off) in string_offsets.iter().enumerate() {
            write_u32_le(&mut dex, string_ids_off + i * 4, off as u32);
            write_u32_le(&mut dex, type_ids_off + i * 4, i as u32);
            let cd_off = class_defs_off + i * CLASS_DEF_ITEM_SIZE;
            write_u32_le(&mut dex, cd_off, i as u32); // class_idx
            write_u32_le(&mut dex, cd_off + 4, 0x0001); // ACC_PUBLIC
            write_u32_le(&mut dex, cd_off + 8, 0xFFFF_FFFF); // NO_INDEX superclass
        }

        dex[data_start..data_start + string_data.len()].copy_from_slice(&string_data);

        write_u32_le(&mut dex, map_off, map_items.len() as u32);
        for (idx, &(typ, size, off)) in map_items.iter().enumerate() {
            let item_off = map_off + 4 + idx * MAP_ITEM_SIZE;
            dex[item_off..item_off + 2].copy_from_slice(&typ.to_le_bytes());
            write_u32_le(&mut dex, item_off + 4, size);
            write_u32_le(&mut dex, item_off + 8, off);
        }

        recompute_sha1_and_adler32(&mut dex);
        dex
    }

    #[test]
    fn sha1_and_adler32_match_known_rfc_vectors() {
        // FIPS 180-4 / RFC 3174: SHA-1("abc") = a9993e364706816aba3e25717850c26c9cd0d89d
        let sha1_abc = compute_sha1(b"abc");
        let hex: String = sha1_abc.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");

        // Multi-block vector (56 bytes -> requires 2nd padding block)
        let sha1_56 = compute_sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        let hex56: String = sha1_56.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex56, "84983e441c3bd26ebaae4aa1f95129e5e54670f1");

        // RFC 1950: Adler-32("Wikipedia") = 0x11e60398
        assert_eq!(compute_adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn strips_selected_class_defs_in_place_and_updates_map_sha1_and_adler32() {
        let mut dex = build_synthetic_dex(
            b"039",
            &[
                "Lcom/example/KeepA;",
                "Lcom/example/StripMe;",
                "Lcom/example/KeepB;",
            ],
        );
        let original_sha1 = dex[12..32].to_vec();
        let original_adler = read_u32_le(&dex, 8).unwrap();

        let stats = strip_dex_classes_in_place(&mut dex, &targets(&["Lcom/example/StripMe;"]))
            .expect("strip should succeed");

        assert_eq!(stats.original_class_count, 3);
        assert_eq!(stats.stripped_class_count, 1);
        assert_eq!(stats.remaining_class_count, 2);

        // Header class_defs_size updated to 2
        assert_eq!(read_u32_le(&dex, 96).unwrap(), 2);
        let class_defs_off = read_u32_le(&dex, 100).unwrap() as usize;
        // Remaining class indices should be 0 (KeepA) and 2 (KeepB), compacted.
        assert_eq!(read_u32_le(&dex, class_defs_off).unwrap(), 0);
        assert_eq!(
            read_u32_le(&dex, class_defs_off + CLASS_DEF_ITEM_SIZE).unwrap(),
            2
        );
        // Trailing freed slot must be zeroed.
        assert!(dex
            [class_defs_off + 2 * CLASS_DEF_ITEM_SIZE..class_defs_off + 3 * CLASS_DEF_ITEM_SIZE]
            .iter()
            .all(|&b| b == 0));

        // map_list TYPE_CLASS_DEF_ITEM size must be updated to 2
        let map_off = read_u32_le(&dex, 52).unwrap() as usize;
        let map_size = read_u32_le(&dex, map_off).unwrap() as usize;
        let mut class_def_map_size = None;
        for i in 0..map_size {
            let item_off = map_off + 4 + i * MAP_ITEM_SIZE;
            if read_u16_le(&dex, item_off).unwrap() == TYPE_CLASS_DEF_ITEM {
                class_def_map_size = Some(read_u32_le(&dex, item_off + 4).unwrap());
            }
        }
        assert_eq!(class_def_map_size, Some(2));

        // SHA-1 and Adler-32 must be recomputed and match buffer contents
        assert_ne!(dex[12..32], original_sha1[..]);
        assert_ne!(read_u32_le(&dex, 8).unwrap(), original_adler);
        assert_eq!(&dex[12..32], &compute_sha1(&dex[32..]));
        assert_eq!(read_u32_le(&dex, 8).unwrap(), compute_adler32(&dex[12..]));
    }

    #[test]
    fn strips_all_classes_and_removes_class_def_entry_from_map_list() {
        let mut dex = build_synthetic_dex(b"040", &["Lcom/example/OnlyClass;"]);
        let stats =
            strip_dex_classes_in_place(&mut dex, &targets(&["Lcom/example/OnlyClass;"])).unwrap();

        assert_eq!(stats.stripped_class_count, 1);
        assert_eq!(stats.remaining_class_count, 0);
        assert_eq!(read_u32_le(&dex, 96).unwrap(), 0);
        assert_eq!(read_u32_le(&dex, 100).unwrap(), 0);

        let map_off = read_u32_le(&dex, 52).unwrap() as usize;
        let map_size = read_u32_le(&dex, map_off).unwrap() as usize;
        assert_eq!(map_size, 4); // removed TYPE_CLASS_DEF_ITEM
        for i in 0..map_size {
            let item_off = map_off + 4 + i * MAP_ITEM_SIZE;
            assert_ne!(read_u16_le(&dex, item_off).unwrap(), TYPE_CLASS_DEF_ITEM);
        }
    }

    #[test]
    fn strips_target_in_dex_whose_class_names_are_mutf8_but_not_utf8() {
        // MUTF-8 menulis U+1F600 sebagai pasangan surrogate 3 byte, dan itu bukan UTF-8 yang sah.
        let mut dex = build_synthetic_dex(b"035", &["Lzz/ABCDEF;", "Lcom/example/StripMe;"]);
        let pos = dex.windows(6).position(|w| w == b"ABCDEF").unwrap();
        dex[pos..pos + 6].copy_from_slice(&[0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80]);

        let obfuscated: &[u8] = b"Lzz/\xED\xA0\xBD\xED\xB8\x80;";
        let mut both = dex.clone();
        let stats = strip_dex_classes_in_place(&mut dex, &targets(&["Lcom/example/StripMe;"]))
            .expect("descriptor MUTF-8 kelas lain tidak boleh menggagalkan pemangkasan");
        assert_eq!(stats.remaining_class_count, 1);

        let only_obfuscated: HashSet<&[u8]> = [obfuscated].into_iter().collect();
        let stats = strip_dex_classes_in_place(&mut both, &only_obfuscated).unwrap();
        assert_eq!(stats.stripped_class_count, 1);
    }

    #[test]
    fn rejects_dex_whose_map_list_has_no_class_def_section_without_touching_buffer() {
        let mut dex = build_synthetic_dex(b"035", &["La/A;", "La/B;"]);
        let map_off = read_u32_le(&dex, 52).unwrap() as usize;
        dex[map_off + 4 + 3 * MAP_ITEM_SIZE] = 0x05;
        let before = dex.clone();
        assert!(matches!(
            strip_dex_classes_in_place(&mut dex, &targets(&["La/A;"])),
            Err(DexStripError::InvalidFormat(_))
        ));
        assert_eq!(dex, before);
    }

    #[test]
    fn rejects_invalid_magic_and_out_of_bounds_tables() {
        let mut bad_magic = build_synthetic_dex(b"035", &["La/B;"]);
        bad_magic[4..7].copy_from_slice(b"041");
        assert!(matches!(
            strip_dex_classes_in_place(&mut bad_magic, &HashSet::new()),
            Err(DexStripError::InvalidHeader(_))
        ));

        let mut bad_bounds = build_synthetic_dex(b"035", &["La/B;"]);
        write_u32_le(&mut bad_bounds, 96, 9999);
        assert!(matches!(
            strip_dex_classes_in_place(&mut bad_bounds, &HashSet::new()),
            Err(DexStripError::OutOfBounds(_))
        ));
    }
}
