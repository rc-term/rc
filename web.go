package main

import "embed"

//go:embed web/index.html web/app.css web/app.js
var webAssets embed.FS
