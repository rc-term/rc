package main

// Whitelisted remote keys: the only key names the server accepts
// and backends translate to terminal input. Shared by the keeper
// backend (byte sequences) and test fakes.

var keyNames = map[string]string{
	"enter":  "Enter",
	"escape": "Escape",
	"ctrl-c": "C-c",
	"tab":    "Tab",
	"up":     "Up",
	"down":   "Down",
	"left":   "Left",
	"right":  "Right",
}

func ValidKey(key string) bool {
	_, ok := keyNames[key]
	return ok
}
