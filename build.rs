fn main() {
    println!("cargo:rerun-if-changed=pcfix.ico");
    let mut r = winresource::WindowsResource::new();
    r.set_icon("pcfix.ico").set("ProductName", "Debloator 2000").set("FileDescription", "Debloator 2000");
    r.compile().expect("the Windows SDK resource compiler is needed");
}
