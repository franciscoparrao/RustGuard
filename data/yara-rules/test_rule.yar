rule RustGuardTestRule {
    meta:
        description = "Test rule for automated testing"
        author = "RustGuard"

    strings:
        $test = "RUSTGUARD-TEST-MALWARE-SAMPLE-DO-NOT-DELETE"

    condition:
        $test
}
