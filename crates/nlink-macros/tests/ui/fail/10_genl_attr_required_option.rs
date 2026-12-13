use nlink_macros::GenlMessage;

#[derive(GenlMessage)]
#[genl_message(cmd = 1u8)]
pub struct RequiredOption {
    #[genl_attr(1u16, required)]
    pub id: Option<u32>,
}

fn main() {}
