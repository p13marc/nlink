use nlink_macros::{GenlMessage, NetlinkAttrs};

#[derive(NetlinkAttrs)]
pub struct Block {
    #[genl_attr(1u16, be, sint)]
    pub offset: i64,
}

#[derive(GenlMessage)]
#[genl_message(cmd = 1u8)]
pub struct BigEndianNest {
    #[genl_attr(1u16, nested, be)]
    pub block: Option<Block>,
}

fn main() {}
