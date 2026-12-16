// Package lab is the network-namespace fault lab (see lab_test.go).
//
// The lab builds a virtual client, router and internet out of Linux network
// namespaces, injects the Phase 1 faults, and checks that `lastgasp doctor`
// names the broken layer for each one. It needs root and only builds on Linux;
// this file keeps the package valid on other platforms.
package lab
