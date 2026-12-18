//! OS CSPRNG helper for event cursor ids and stream epochs (no unsafe, no extra dependency).

use std::fs::File;
use std::io::Read;

use crate::StoreError;

pub(crate) fn random_16() -> Result<[u8; 16], StoreError> {
    let mut file = File::open("/dev/urandom").map_err(StoreError::Io)?;
    let mut bytes = [0u8; 16];
    file.read_exact(&mut bytes).map_err(StoreError::Io)?;
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(StoreError::Database(
            "OS CSPRNG returned all-zero bytes".to_string(),
        ));
    }
    Ok(bytes)
}
