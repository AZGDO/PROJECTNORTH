c = open("crates/north-core/src/lib.rs", encoding="utf-8").read()
old = """    pub const INVALID_PARAMETER_1: Self = Self(0xC000_00F0);
    pub const INVALID_PARAMETER_2: Self = Self(0xC000_00F1);
    pub const INVALID_PARAMETER_3: Self = Self(0xC000_00F2);
    pub const INVALID_PARAMETER_4: Self = Self(0xC000_00F3);
    pub const INVALID_PARAMETER_5: Self = Self(0xC000_00F4);
    pub const INVALID_PARAMETER_6: Self = Self(0xC000_00F5);"""
new = """    pub const INVALID_PARAMETER_1: Self = Self(0xC000_00EF);
    pub const INVALID_PARAMETER_2: Self = Self(0xC000_00F0);
    pub const INVALID_PARAMETER_3: Self = Self(0xC000_00F1);
    pub const INVALID_PARAMETER_4: Self = Self(0xC000_00F2);
    pub const INVALID_PARAMETER_5: Self = Self(0xC000_00F3);
    pub const INVALID_PARAMETER_6: Self = Self(0xC000_00F4);
    pub const INVALID_PARAMETER_7: Self = Self(0xC000_00F5);
    pub const INVALID_PARAMETER_8: Self = Self(0xC000_00F6);"""
assert old in c
c = c.replace(old, new, 1)
open("crates/north-core/src/lib.rs", "w", encoding="utf-8", newline="\n").write(c)

for path in ["crates/north-boot/src/lib.rs", "crates/north-core/src/system_calls.rs"]:
    s = open(path, encoding="utf-8").read()
    protect = '''            "NORTH: wait multiple32 proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER_1.0);'''
    assert protect in s, path
    s = s.replace(protect, protect + " // KEEP-P1")
    for n in [6, 5, 4, 3, 2, 1]:
        s = s.replace("INVALID_PARAMETER_%d" % n, "INVALID_PARAMETER_%d" % (n + 1))
    s = s.replace("INVALID_PARAMETER_2.0); // KEEP-P1", "INVALID_PARAMETER_1.0);")
    assert "KEEP-P1" not in s
    open(path, "w", encoding="utf-8", newline="\n").write(s)
print("renumbered")
