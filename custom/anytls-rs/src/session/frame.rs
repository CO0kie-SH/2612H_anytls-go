pub const CMD_WASTE: u8 = 0; // Paddings
pub const CMD_SYN: u8 = 1; // stream open
pub const CMD_PSH: u8 = 2; // data push
pub const CMD_FIN: u8 = 3; // stream close, a.k.a EOF mark
pub const CMD_SETTINGS: u8 = 4; // Settings (Client send to Server)
pub const CMD_ALERT: u8 = 5; // Alert
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6; // update padding scheme
// Since version 2
pub const CMD_SYNACK: u8 = 7; // Server reports to the client that the stream has been opened
pub const CMD_HEART_REQUEST: u8 = 8; // Keep alive command
pub const CMD_HEART_RESPONSE: u8 = 9; // Keep alive command
pub const CMD_SERVER_SETTINGS: u8 = 10; // Settings (Server send to client)

pub const HEADER_OVERHEAD_SIZE: usize = 1 + 4 + 2;

#[derive(Debug, Clone)]
pub struct Frame {
    pub cmd: u8,
    pub sid: u32,
    pub data: Vec<u8>,
}

impl Frame {
    pub fn new(cmd: u8, sid: u32) -> Self {
        Self {
            cmd,
            sid,
            data: Vec::new(),
        }
    }

    pub fn with_data(cmd: u8, sid: u32, data: Vec<u8>) -> Self {
        Self { cmd, sid, data }
    }

    pub fn encode(&self) -> Vec<u8> {
        encode_frame(self.cmd, self.sid, &self.data)
    }
}

pub fn encode_frame(cmd: u8, sid: u32, data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len() <= u16::MAX as usize);
    let mut out = Vec::with_capacity(HEADER_OVERHEAD_SIZE + data.len());
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

#[derive(Debug, Clone, Copy)]
pub struct RawHeader([u8; HEADER_OVERHEAD_SIZE]);

impl RawHeader {
    pub fn from_bytes(buf: [u8; HEADER_OVERHEAD_SIZE]) -> Self {
        Self(buf)
    }

    pub fn cmd(&self) -> u8 {
        self.0[0]
    }

    pub fn stream_id(&self) -> u32 {
        u32::from_be_bytes([self.0[1], self.0[2], self.0[3], self.0[4]])
    }

    pub fn length(&self) -> u16 {
        u16::from_be_bytes([self.0[5], self.0[6]])
    }
}
