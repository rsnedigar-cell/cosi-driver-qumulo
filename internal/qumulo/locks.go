package qumulo

import (
	"context"
	"path"
	"strings"
	"sync"
)

// KeyedMutex serializes work per string key. Unlike a plain sync.Mutex it is
// shared across Connection instances (different credentials or cache entries
// for the same cluster) and lock acquisition honors context cancellation.
// Entries are reference counted so idle keys do not accumulate.
type KeyedMutex struct {
	mu      sync.Mutex
	entries map[string]*keyedEntry
}

type keyedEntry struct {
	ch   chan struct{}
	refs int
}

// NewKeyedMutex returns an empty keyed mutex.
func NewKeyedMutex() *KeyedMutex {
	return &KeyedMutex{entries: make(map[string]*keyedEntry)}
}

// Lock blocks until key is free or ctx is done. The returned function
// releases the lock and must be called exactly once.
func (k *KeyedMutex) Lock(ctx context.Context, key string) (func(), error) {
	k.mu.Lock()
	if k.entries == nil {
		k.entries = make(map[string]*keyedEntry)
	}
	e := k.entries[key]
	if e == nil {
		e = &keyedEntry{ch: make(chan struct{}, 1)}
		k.entries[key] = e
	}
	e.refs++
	k.mu.Unlock()

	select {
	case e.ch <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() {
				<-e.ch
				k.release(key, e)
			})
		}, nil
	case <-ctx.Done():
		k.release(key, e)
		return nil, ctx.Err()
	}
}

func (k *KeyedMutex) release(key string, e *keyedEntry) {
	k.mu.Lock()
	defer k.mu.Unlock()
	e.refs--
	if e.refs == 0 && k.entries[key] == e {
		delete(k.entries, key)
	}
}

// size reports the number of tracked keys (tests only).
func (k *KeyedMutex) size() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.entries)
}

// clusterLocks serializes read-modify-write cycles on cluster objects
// (bucket policies, directory ACLs) process-wide, independent of which cached
// Connection performs them.
var clusterLocks = NewKeyedMutex()

// ClusterKey is the canonical cluster identity used for process-wide locks:
// lower-cased host and effective REST port.
func (c *Connection) ClusterKey() string {
	if c == nil || c.baseURL == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(c.baseURL.Hostname(), ".")) + ":" + c.baseURL.Port()
}

func (c *Connection) lockObject(ctx context.Context, kind, name string) (func(), error) {
	return clusterLocks.Lock(ctx, c.ClusterKey()+"\x00"+kind+"\x00"+name)
}

func canonicalLockPath(p string) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}
