// SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>
//
// SPDX-License-Identifier: Apache-2.0

package firme

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strings"
)

// The Arm DRTM event log is a TCG crypto-agile event log (TCG PC Client PFP,
// section 10): a TCG_PCClientPCREvent carrying the Spec ID Event03, then
// TCG_PCR_EVENT2 records. The DCE logs its events up to the last
// EVTYPE_ARM_SEPARATOR (DEN0113 1.4B, Table 19), and the launched kernel, such
// as Linux Secure Launch, appends its own after it.
const (
	EvNoAction         = 0x3
	EvtypeArmBase      = 0x9000
	EvtypeArmDLME      = EvtypeArmBase + 4
	EvtypeArmSeparator = EvtypeArmBase + 10
	EvtypeArmNoAction  = EvtypeArmBase + 13

	TPMAlgSHA256 = 0x000B
	TPMAlgSHA384 = 0x000C
	TPMAlgSHA512 = 0x000D
)

// Event is one TCG_PCR_EVENT2 of the log.
type Event struct {
	PCR     uint32
	Type    uint32
	Digests map[uint16][]byte
	Data    []byte
}

// EventLog is a parsed DRTM event log.
type EventLog struct {
	Events []Event
	// dce is the number of events up to and including the last separator.
	dce int
}

// ParseEventLog parses a crypto-agile event log and finds the DCE's events.
func ParseEventLog(data []byte) (*EventLog, error) {
	if len(data) < 32 {
		return nil, fmt.Errorf("event log has %d bytes, too short for a Spec ID event", len(data))
	}
	le := binary.LittleEndian
	if le.Uint32(data[4:]) != EvNoAction {
		return nil, errors.New("event log does not start with an EV_NO_ACTION Spec ID event")
	}
	size := int(le.Uint32(data[28:]))
	if 32+size > len(data) || size < 28 {
		return nil, errors.New("event log ends inside the Spec ID event")
	}
	spec := data[32 : 32+size]
	if !bytes.HasPrefix(spec, []byte("Spec ID Event03\x00")) {
		return nil, errors.New("event log is not crypto-agile: no Spec ID Event03")
	}
	count := int(le.Uint32(spec[24:]))
	if 28+4*count > len(spec) {
		return nil, errors.New("Spec ID event lists more algorithms than it holds")
	}
	sizes := map[uint16]int{}
	for i := 0; i < count; i++ {
		sizes[le.Uint16(spec[28+4*i:])] = int(le.Uint16(spec[30+4*i:]))
	}

	log := &EventLog{}
	offset := 32 + size
	for offset < len(data) {
		n := len(log.Events) + 1
		if offset+12 > len(data) {
			return nil, fmt.Errorf("event log ends inside event %d", n)
		}
		ev := Event{
			PCR:     le.Uint32(data[offset:]),
			Type:    le.Uint32(data[offset+4:]),
			Digests: map[uint16][]byte{},
		}
		digests := int(le.Uint32(data[offset+8:]))
		offset += 12
		for i := 0; i < digests; i++ {
			if offset+2 > len(data) {
				return nil, fmt.Errorf("event log ends inside event %d", n)
			}
			alg := le.Uint16(data[offset:])
			dsize, ok := sizes[alg]
			if !ok {
				return nil, fmt.Errorf("event %d has a digest of algorithm 0x%x the Spec ID event does not list", n, alg)
			}
			if offset+2+dsize > len(data) {
				return nil, fmt.Errorf("event log ends inside event %d", n)
			}
			ev.Digests[alg] = data[offset+2 : offset+2+dsize]
			offset += 2 + dsize
		}
		if offset+4 > len(data) {
			return nil, fmt.Errorf("event log ends inside event %d", n)
		}
		dataSize := int(le.Uint32(data[offset:]))
		offset += 4
		if offset+dataSize > len(data) {
			return nil, fmt.Errorf("event log ends inside the data of event %d", n)
		}
		ev.Data = data[offset : offset+dataSize]
		offset += dataSize
		log.Events = append(log.Events, ev)
	}

	log.dce = -1
	for i, ev := range log.Events {
		if ev.Type == EvtypeArmSeparator {
			log.dce = i + 1
		}
	}
	if log.dce < 0 {
		return nil, errors.New("event log has no EVTYPE_ARM_SEPARATOR, the end of the DCE's events")
	}
	return log, nil
}

// Extended reports whether an event was extended into a register: every
// event but the EV_NO_ACTION and EVTYPE_ARM_NO_ACTION ones.
func (ev Event) Extended() bool {
	return ev.Type != EvNoAction && ev.Type != EvtypeArmNoAction
}

// KernelEvents returns the extended events after the DCE's last separator:
// the measurements of the launched kernel.
func (l *EventLog) KernelEvents() []Event {
	var out []Event
	for _, ev := range l.Events[l.dce:] {
		if ev.Extended() {
			out = append(out, ev)
		}
	}
	return out
}

// DCEEvents returns the extended events up to and including the DCE's last
// separator.
func (l *EventLog) DCEEvents() []Event {
	var out []Event
	for _, ev := range l.Events[:l.dce] {
		if ev.Extended() {
			out = append(out, ev)
		}
	}
	return out
}

// AllEvents returns every extended event of the log, the DCE's included.
func (l *EventLog) AllEvents() []Event {
	var out []Event
	for _, ev := range l.Events {
		if ev.Extended() {
			out = append(out, ev)
		}
	}
	return out
}

// DLME returns the DCE's EVTYPE_ARM_DLME event.
func (l *EventLog) DLME() (Event, error) {
	var found []Event
	for _, ev := range l.Events[:l.dce] {
		if ev.Type == EvtypeArmDLME {
			found = append(found, ev)
		}
	}
	if len(found) != 1 {
		return Event{}, fmt.Errorf("event log has %d EVTYPE_ARM_DLME events among the DCE's, expected 1", len(found))
	}
	return found[0], nil
}

// Description returns an event's data as text, as Linux Secure Launch logs
// its event names (CMDLINE, initrd, ACPI:<signature>).
func (ev Event) Description() string {
	return string(bytes.TrimRight(ev.Data, "\x00"))
}

// HashByName returns a hash by its COSE or IANA name (sha-256, sha-384,
// sha-512), or, for an empty name, by its digest size.
func HashByName(name string, size int) (hash.Hash, error) {
	switch strings.ToLower(name) {
	case "sha-256":
		return sha256.New(), nil
	case "sha-384":
		return sha512.New384(), nil
	case "sha-512":
		return sha512.New(), nil
	case "":
		switch size {
		case 32:
			return sha256.New(), nil
		case 48:
			return sha512.New384(), nil
		case 64:
			return sha512.New(), nil
		}
	}
	return nil, fmt.Errorf("no hash algorithm %q of %d bytes", name, size)
}

// TPMAlgFor returns the TPM algorithm ID of a digest size, and its hash.
func TPMAlgFor(size int) (uint16, func() hash.Hash, error) {
	if _, err := HashByName("", size); err != nil {
		return 0, nil, err
	}
	alg := map[int]uint16{32: TPMAlgSHA256, 48: TPMAlgSHA384, 64: TPMAlgSHA512}[size]
	newHash := func() hash.Hash {
		h, _ := HashByName("", size)
		return h
	}
	return alg, newHash, nil
}

// Fold returns the register value after extending the digests into a zero
// register of the hash's size: R = H(R || d).
func Fold(newHash func() hash.Hash, size int, digests [][]byte) []byte {
	reg := make([]byte, size)
	for _, d := range digests {
		h := newHash()
		h.Write(reg)
		h.Write(d)
		reg = h.Sum(nil)
	}
	return reg
}

// DigestsOf returns the events' digests of one algorithm, in order.
func DigestsOf(events []Event, alg uint16) ([][]byte, error) {
	out := make([][]byte, 0, len(events))
	for _, ev := range events {
		d, ok := ev.Digests[alg]
		if !ok {
			return nil, fmt.Errorf("event %q (type 0x%x) has no digest of algorithm 0x%x", ev.Description(), ev.Type, alg)
		}
		out = append(out, d)
	}
	return out, nil
}

// LogEvent is a kernel event, for matching against reference values.
type LogEvent struct {
	Description string `json:"description"`
	Digest      []byte `json:"digest"`
}

// KernelLogEvents returns the kernel's events with a digest of the
// algorithm, by description.
func (l *EventLog) KernelLogEvents(alg uint16) []LogEvent {
	var out []LogEvent
	for _, ev := range l.KernelEvents() {
		if d, ok := ev.Digests[alg]; ok {
			out = append(out, LogEvent{Description: ev.Description(), Digest: d})
		}
	}
	return out
}

// MatchEvents checks the kernel's events against reference values by
// description: every event with reference values matches one, and every
// description with reference values occurs. Events without reference
// values, such as ACPI tables a CI build does not know, are not checked.
// Returns the mismatches.
func MatchEvents(refs map[string][][]byte, events []LogEvent) []string {
	var mismatches []string
	seen := map[string]bool{}
	for i, ev := range events {
		allowed, ok := refs[ev.Description]
		if !ok {
			continue
		}
		seen[ev.Description] = true
		match := false
		for _, a := range allowed {
			if bytes.Equal(a, ev.Digest) {
				match = true
				break
			}
		}
		if !match {
			mismatches = append(mismatches, fmt.Sprintf("kernel event %d (%s) matches no reference value", i+1, ev.Description))
		}
	}
	for name := range refs {
		if !seen[name] {
			mismatches = append(mismatches, fmt.Sprintf("the log has no %s event", name))
		}
	}
	return mismatches
}
