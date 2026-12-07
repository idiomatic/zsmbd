//! Compiles the whole server, as a host that starts one does.
const smbd = @import("smbd");

pub fn main() void {
    _ = &smbd.Server.start;
    _ = &smbd.Server.activity;
}
