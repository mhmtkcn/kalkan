package main

import (
	"os"
	"testing"
)

func TestMutationLock(t *testing.T) {
	dir := t.TempDir()
	uid := uint32(os.Geteuid())
	a, e := openMutationLock(dir, uid)
	if e != nil {
		t.Fatal(e)
	}
	if b, e := openMutationLock(dir, uid); e == nil {
		b.Close()
		a.Close()
		t.Fatal("concurrent mutation admitted")
	}
	a.Close()
	b, e := openMutationLock(dir, uid)
	if e != nil {
		t.Fatal(e)
	}
	b.Close()
}
