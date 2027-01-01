package decoy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"hash/maphash"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

const (
	MaxAlertScore = 1
	WriteTimeout  = time.Second
)

type Budget struct {
	mu        sync.Mutex
	seed      maphash.Seed
	sourceKey [32]byte
	global    counter
	zones     [64]counter
	sources   [8192]counter
	writers   chan struct{}
}

type counter struct {
	window int64
	count  uint16
}

func NewBudget() *Budget {
	budget := &Budget{seed: maphash.MakeSeed(), writers: make(chan struct{}, 16)}
	rand.Read(budget.sourceKey[:])
	return budget
}

func (budget *Budget) Allow(now time.Time, zone, clientIP string) bool {
	second := now.Unix()
	zoneBucket := maphash.String(budget.seed, zone) % uint64(len(budget.zones))
	sourceBucket := budget.sourceHash(second/60, zone, clientIP) % uint64(len(budget.sources))
	budget.mu.Lock()
	defer budget.mu.Unlock()
	global, local, source := &budget.global, &budget.zones[zoneBucket], &budget.sources[sourceBucket]
	if global.used(second) >= 128 || local.used(second) >= 16 || source.used(second/60) >= 10 {
		return false
	}
	global.count++
	local.count++
	source.count++
	return true
}

func (budget *Budget) Source(now time.Time, zone, clientIP string) string {
	var scratch [32]byte
	mac := hmac.New(sha256.New, budget.sourceKey[:])
	_, _ = mac.Write(strconv.AppendInt(scratch[:0], now.Unix()/86400, 10))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(zone))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(sourceAddr(clientIP).AppendTo(scratch[:0]))
	return hex.EncodeToString(mac.Sum(scratch[:0])[:8])
}

func (budget *Budget) sourceHash(window int64, zone, clientIP string) uint64 {
	var hash maphash.Hash
	hash.SetSeed(budget.seed)
	var scratch [32]byte
	_, _ = hash.Write(strconv.AppendInt(scratch[:0], window, 10))
	_ = hash.WriteByte(0)
	_, _ = hash.WriteString(zone)
	_ = hash.WriteByte(0)
	_, _ = hash.Write(sourceAddr(clientIP).AppendTo(scratch[:0]))
	return hash.Sum64()
}

func sourceAddr(clientIP string) netip.Addr {
	addr, _ := netip.ParseAddr(clientIP)
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().Addr()
	}
	return addr
}

func (state *counter) used(window int64) uint16 {
	if state.window != window {
		*state = counter{window: window}
	}
	return state.count
}

func (budget *Budget) AcquireWriter() bool {
	select {
	case budget.writers <- struct{}{}:
		return true
	default:
		return false
	}
}

func (budget *Budget) ReleaseWriter() { <-budget.writers }
