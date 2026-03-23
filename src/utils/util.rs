pub fn u32_to_u8_be(val: u32) -> [u8; 4] {
    val.to_be_bytes()
}

pub fn u8_be_to_u32(val: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*val)
}

pub fn u64_to_u8_be(val: u64) -> [u8; 8] {
    val.to_be_bytes()
}

pub fn u8_be_to_u64(val: &[u8; 8]) -> u64 {
    u64::from_be_bytes(*val)
}

pub fn xor_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}

pub fn u8_to_u32_be(val: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*val)
}

pub fn u32_to_u8_be_array(val: u32) -> [u8; 4] {
    val.to_be_bytes()
}

pub fn u8_slice_to_u32_be(val: &[u8]) -> u32 {
    let mut arr = [0u8; 4];
    arr.copy_from_slice(&val[..4]);
    u32::from_be_bytes(arr)
}

pub fn bytes_to_u32_words(data: &[u8]) -> Vec<u32> {
    data.chunks(4)
        .map(|chunk| {
            let mut arr = [0u8; 4];
            arr[..chunk.len()].copy_from_slice(chunk);
            u32::from_be_bytes(arr)
        })
        .collect()
}

pub fn u32_words_to_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|&w| w.to_be_bytes()).collect()
}