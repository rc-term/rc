package main

import "embed"

//go:embed web/index.html web/app.css web/app.js web/pair.html web/pair.js web/manifest.webmanifest web/icon-180.png web/icon-512.png
var webAssets embed.FS
