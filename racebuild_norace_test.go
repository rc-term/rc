//go:build !race

package main

// raceBuild reports whether this test binary was built with the
// race detector. Keeper subprocesses in acceptance tests are this
// binary re-executed, so under -race their RSS carries detector
// shadow memory and inflated heap high-water marks that bound
// assertions must allow for (production keepers are not
// race-instrumented).
const raceBuild = false
