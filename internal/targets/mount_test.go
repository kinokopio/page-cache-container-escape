package targets

import "testing"

const sampleMountInfo = `1349 1236 0:121 / / rw,relatime - overlay overlay rw,lowerdir=/low,upperdir=/up
1368 1349 0:165 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
1380 1349 252:2 /var/lib/kubelet/pods/p/volumes/kubernetes.io~empty-dir/ld64 /lib64 rw,relatime - ext4 /dev/vda2 rw
1410 1349 0:30 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw
`

func TestParseMountInfoLongestMount(t *testing.T) {
	mp, fstype, ok := parseMountInfo([]byte(sampleMountInfo), "/lib64/ld-linux-x86-64.so.2")
	if !ok || mp != "/lib64" || fstype != "ext4" {
		t.Fatalf("lib64 mount = %q %q %v", mp, fstype, ok)
	}
	mp, fstype, ok = parseMountInfo([]byte(sampleMountInfo), "/usr/bin/python3")
	if !ok || mp != "/" || fstype != "overlay" {
		t.Fatalf("root mount = %q %q %v", mp, fstype, ok)
	}
	mp, fstype, ok = parseMountInfo([]byte(sampleMountInfo), "/tmp/foo")
	if !ok || mp != "/tmp" || fstype != "tmpfs" {
		t.Fatalf("tmp mount = %q %q %v", mp, fstype, ok)
	}
}

func TestParseMountInfoPersistentClassification(t *testing.T) {
	mp, ft, ok := parseMountInfo([]byte(sampleMountInfo), "/lib64/ld-linux-x86-64.so.2")
	if !ok {
		t.Fatal("expected mount info")
	}
	persistent := !(mp == "/" && ft == "overlay")
	if !persistent {
		t.Fatalf("expected /lib64 emptyDir mount to be persistent")
	}
	mp, ft, ok = parseMountInfo([]byte(sampleMountInfo), "/lib/ld-linux.so")
	if !ok {
		t.Fatal("expected root mount info")
	}
	if mp != "/" || ft != "overlay" {
		t.Fatalf("expected root overlay, got %q %q", mp, ft)
	}
}
