// Compiled with Shared/MaxRenewal.swift by ios.yml: the app reads what the tunnel's helper wrote (acctRenewal.save of
// Rawline's qwdtt/turn_account.go; the file below was sealed by Go's crypto/cipher).
import Foundation

let file = Data(base64Encoded: "AQEBAQEBAQEBAQEBDcP70uDTjW20sP4bKxUVApuYcJIh9Ax1bwBxUgSNDt760T+IqCO9uWtBLTv2GNz87X/YOm6Oz2nAd5E44Ebjpp3ePARt/gcfAjt/VJhBI8V/rRdYaK91DxYTe5Pa+r1sb7599c+lfq9WbRDLAtghjHgXoVGxCG/xwsHhRvsL+/o+bo8zTAjbBiuLGD1a4cndk3lYgw==")!
let key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
let (first, second) = (String(repeating: "a", count: 40), String(repeating: "b", count: 40))

func check(_ ok: Bool, _ what: String) {
    if !ok { print("FAIL: \(what)"); exit(1) }
}

check(MaxRenewal.token(file, key: key, continuing: first) == second, "the renewed session is taken")
check(MaxRenewal.token(file, key: key, continuing: second) == nil, "one already taken is not taken again")
check(MaxRenewal.token(file, key: key, continuing: String(repeating: "c", count: 40)) == nil, "another account's is refused")
check(MaxRenewal.token(file, key: MaxRenewal.newKey(), continuing: first) == nil, "a wrong key is refused")
check(MaxRenewal.token(Data([1, 2, 3]), key: key, continuing: first) == nil, "a damaged file is refused")
check(Data(base64Encoded: MaxRenewal.newKey())?.count == 32, "a key has 32 bytes")
let directory = URL(fileURLWithPath: "/tmp")
check(MaxRenewal.file(key: "x", in: directory) != MaxRenewal.file(key: "y", in: directory), "each key has its own file")
print("ok")
