use sha3::{Sha3_256, Digest};

pub struct SessionState {
    pub last_epoch: u32,
    pub current_key: [u8; 32],
}

impl SessionState {
    pub fn new(initial_key: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            current_key: initial_key,
        }
    }

    pub fn check_replay(&self, epoch: u32) -> bool {
        epoch > self.last_epoch
    }

    pub fn update_key(&mut self, ciphertext: &[u8], epoch: u32) {
        let mut hasher = Sha3_256::new();
        hasher.update(self.current_key);
        hasher.update(epoch.to_be_bytes());
        hasher.update(ciphertext);

        let result = hasher.finalize();

        self.current_key.copy_from_slice(&result[..32]);
        self.last_epoch = epoch;
    }
}
