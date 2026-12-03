# Firmware hashes (SHA-256)

Computed 2026-11-13 immediately after download; `1.6.0.6` added
2026-12-02 after it turned out to be the version running on the
project's own switch (see `../../docs/HARDWARE.md`); `1.6.0.3`,
`1.6.0.10`, `1.6.0.11`, `1.6.0.15`, `1.6.0.21`, and `1.6.0.24` added the
same day after probing NETGEAR's own download server for every version
number in the `1.6.0.X` series (see `../../docs/FIRMWARE-FORMAT.md`'s
version-history table).

## Zip archives (as downloaded)

```
d1fa6365599b917419c0ad2d590dac9317fdb23f94e9c7c5ccc824177099475c  GS105Ev2_V1.6.0.3.zip
617dffd64fc31a8cb750d4a3cefc6fca9d620b33baff6c765c8fb1e3d995ee44  GS105Ev2_V1.6.0.4.zip
a1b29df15a3c985523cc6a6efc3f23d41fb9df57391667f4cb747323be445703  GS105Ev2_V1.6.0.6.zip
ad53ec6b7112829ee97b765ce44ddafd14128c760e165b6d67edbdfba7f48107  GS105Ev2_V1.6.0.10.zip
8e8e1c63b66f4ae53b73c59fcdd319900aabeba28538373e813765ae5d727a48  GS105Ev2_V1.6.0.11.zip
e4972b93534b745a8e7eafbb3909363704ca3822560c8350c359ff76a30b3cde  GS105Ev2_V1.6.0.15.zip
27be1c9a6946a3f4cf542f62f10cac50ae440069c3893d13f4aadbfd4828ae50  GS105Ev2_V1.6.0.21.zip
b7e8f1b730c76989a04b7a1b235c9a9ef00bbb4dbb3eae2e63b1c2f098e87a79  GS105Ev2_V1.6.0.24.zip
f274c49f853e5e0d824fb9ad4c01d323c51595d6c5d958fefd57e3128ebf9f98  GS105Ev2_V1.6.0.25.zip
```

## Inner `.bin` images (extracted)

```
01e962369bfbf3b6c847c218f9a8cae1398cb55e5cee5e5af143d215049f49b9  GS105Ev2_V1.6.0.3.bin
5c2f77282bd6d8b562a6c0d0621ef57e115d1d2dd63bb9e3cec7f09c352e927c  GS105Ev2_V1.6.0.4.bin
0c9f85bfa90fe3bf8584ade878d69a56501663968f9800467ae56f508ffafda9  GS105Ev2_V1.6.0.6.bin
4c0bdca396bd191f089d7ec7af6e9acdf6ad8fec0a1065c33dc4a315955074ff  GS105Ev2_V1.6.0.10.bin
d78da39076b5cb782b00b285b4630bbae763fae0a03c6d964a5cfba4164f153d  GS105Ev2_V1.6.0.11.bin
fc75b69db724f17c243d6ca2f585c38e6906adaafb1445fbb95b3bb9b007f5b3  GS105Ev2_V1.6.0.15.bin
9e292080beb59a195e5492d9c23103ee8f663c8bcd4eb565818dd486259097ba  GS105Ev2_V1.6.0.21.bin
c04c962b613186f04fcd9602da6468810b8677326919e3303a5bc435b1272b5a  GS105Ev2_V1.6.0.24.bin
08a0e8048d22c4c810c86ac0292e9271e7aa14610e971613c0d08c309badda66  GS105Ev2_V1.6.0.25.bin
```

Verify with:

```powershell
Get-FileHash .\GS105Ev2_V1.6.0.25.zip -Algorithm SHA256
```

Other `1.6.0.X` version numbers were checked and do not exist on
NETGEAR's server (HTTP 403, not 404 — the bucket returns 403 for an
absent key): `1`, `2`, `5`, `7`, `8`, `9`, `12`, `13`, `14`, `16`-`20`,
`22`, `23`, `26`+. This project has not checked for a `1.5.0.X` or
`1.7.0.X` series.
