# Firmware hashes (SHA-256)

Computed 2026-11-13 immediately after download; `1.6.0.6` added
2026-12-02 after it turned out to be the version running on the
project's own switch (see `../../docs/HARDWARE.md`).

## Zip archives (as downloaded)

```
f274c49f853e5e0d824fb9ad4c01d323c51595d6c5d958fefd57e3128ebf9f98  GS105Ev2_V1.6.0.25.zip
617dffd64fc31a8cb750d4a3cefc6fca9d620b33baff6c765c8fb1e3d995ee44  GS105Ev2_V1.6.0.4.zip
a1b29df15a3c985523cc6a6efc3f23d41fb9df57391667f4cb747323be445703  GS105Ev2_V1.6.0.6.zip
```

## Inner `.bin` images (extracted)

```
08a0e8048d22c4c810c86ac0292e9271e7aa14610e971613c0d08c309badda66  GS105Ev2_V1.6.0.25.bin
5c2f77282bd6d8b562a6c0d0621ef57e115d1d2dd63bb9e3cec7f09c352e927c  GS105Ev2_V1.6.0.4.bin
0c9f85bfa90fe3bf8584ade878d69a56501663968f9800467ae56f508ffafda9  GS105Ev2_V1.6.0.6.bin
```

Verify with:

```powershell
Get-FileHash .\GS105Ev2_V1.6.0.25.zip -Algorithm SHA256
```
