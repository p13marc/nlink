use nlink_macros::GenlMessage;

#[derive(GenlMessage)]
#[genl_message(cmd = 1u8)]
pub struct BigEndianString {
    #[genl_attr(1u16, be)]
    pub name: String,
}

fn main() {}
