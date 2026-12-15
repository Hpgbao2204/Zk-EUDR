#![no_main]
sp1_zkvm::entrypoint!(main);
use ccvm_lib::{run, Input};

pub fn main() {
    let inp = sp1_zkvm::io::read::<Input>();
    let out = run(&inp);
    sp1_zkvm::io::commit(&out);
}
