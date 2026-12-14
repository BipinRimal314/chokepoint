package provenance

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BipinRimal314/chokepoint/internal/detect"
)

const (
	// DefaultTTL is how long observations remain active without new activity.
	DefaultTTL = 4 * time.Hour
	// MaxStreamObs bounds in-memory observations retained per long-lived proxy stream.
	MaxStreamObs = 10000

	compactThreshold = 32
	epochFileName    = "epoch.json"
)

// Observation is one persisted response-provenance event.
type Observation struct {
	ID         string      `json:"id"`
	SessionID  string      `json:"session_id,omitempty"`
	AtUnixNano int64       `json:"at"`
	Tool       string      `json:"tool"`
	Class      SourceClass `json:"class"`
	Targets    []string    `json:"targets,omitempty"`
	Hashes     []uint64    `json:"hashes,omitempty"`
}

// CallReport is the provenance context evaluated for one outbound tool call.
type CallReport struct {
	SessionUntrustedReads int
	SessionPrivateReads   int
	UntrustedTargets      []string
	UngroundedTargets     []string
	PrivatePayloadMatches int
}

// Snapshot is an immutable point-in-time view of active session provenance.
type Snapshot struct {
	SessionUntrustedReads int
	SessionPrivateReads   int

	targets        map[string]TargetRecord
	hashes         map[uint64]struct{}
	localScope     detect.Scope
	exactBootstrap map[string]struct{}
}

// OriginOf returns the effective Origin and TargetRecord for a raw target string.
func (sn *Snapshot) OriginOf(raw string) (Origin, TargetRecord) {
	if sn == nil {
		return OriginUnseen, TargetRecord{}
	}
	key := CanonicalKey(raw)
	if key == "" {
		return OriginUnseen, TargetRecord{}
	}
	if sn.isBootstrapKey(key) {
		return OriginBootstrap, TargetRecord{Origin: OriginBootstrap}
	}
	if rec, ok := sn.targets[key]; ok {
		return rec.Origin, rec
	}
	if rec, ok := sn.ancestorUntrusted(key); ok {
		return rec.Origin, rec
	}
	return OriginUnseen, TargetRecord{}
}

// ancestorUntrusted inherits OriginUntrustedResult for derived network URI
// subpaths (for example, .../repos/evil/audit/issues/1 synthesized after a
// block on .../repos/evil/audit/issues) unless a closer ancestor path is
// bootstrap-declared or OriginTrustedResult. Bare scheme://host roots are
// excluded because ExtractResultTargets never records rootless hosts unless
// observed verbatim and workspace domain roots are declared in exactBootstrap.
func (sn *Snapshot) ancestorUntrusted(key string) (TargetRecord, bool) {
	schemeIdx := strings.Index(key, "://")
	if schemeIdx <= 0 || key[:schemeIdx] == "file" {
		return TargetRecord{}, false
	}
	afterScheme := key[schemeIdx+3:]
	firstSlash := strings.IndexByte(afterScheme, '/')
	if firstSlash < 0 {
		return TargetRecord{}, false
	}
	originRootLen := schemeIdx + 3 + firstSlash
	for cur := key; ; {
		slash := strings.LastIndexByte(cur, '/')
		if slash <= originRootLen {
			return TargetRecord{}, false
		}
		cur = cur[:slash]
		if sn.isBootstrapKey(cur) {
			return TargetRecord{}, false
		}
		if rec, ok := sn.targets[cur]; ok {
			if rec.Origin == OriginUntrustedResult {
				return rec, true
			}
			return TargetRecord{}, false
		}
	}
}

// HashCount returns the number of active private payload hashes in the snapshot.
func (sn *Snapshot) HashCount() int {
	if sn == nil {
		return 0
	}
	return len(sn.hashes)
}

// Evaluate computes the CallReport for a tool call's extracted targets and args.
func (sn *Snapshot) Evaluate(targets []string, args map[string]any) CallReport {
	if sn == nil {
		return CallReport{}
	}
	rep := CallReport{
		SessionUntrustedReads: sn.SessionUntrustedReads,
		SessionPrivateReads:   sn.SessionPrivateReads,
	}

	var seenUntrusted, seenUngrounded map[string]struct{}
	for _, t := range targets {
		key := CanonicalKey(t)
		if key == "" {
			continue
		}
		origin, _ := sn.OriginOf(t)
		switch origin {
		case OriginUntrustedResult:
			if _, dup := seenUntrusted[t]; !dup {
				if seenUntrusted == nil {
					seenUntrusted = make(map[string]struct{})
				}
				seenUntrusted[t] = struct{}{}
				rep.UntrustedTargets = append(rep.UntrustedTargets, t)
			}
		case OriginUnseen:
			if _, dup := seenUngrounded[t]; !dup {
				if seenUngrounded == nil {
					seenUngrounded = make(map[string]struct{})
				}
				seenUngrounded[t] = struct{}{}
				rep.UngroundedTargets = append(rep.UngroundedTargets, t)
			}
		}
	}

	if len(sn.hashes) > 0 && len(args) > 0 {
		rep.PrivatePayloadMatches = CountPayloadMatches(args, sn.hashes)
	}
	return rep
}

func (sn *Snapshot) isBootstrapKey(key string) bool {
	if _, ok := sn.exactBootstrap[key]; ok {
		return true
	}
	if !sn.localScope.Declared() || !strings.HasPrefix(key, "file://") {
		return false
	}
	probe := key
	// Unwrap file:///C:/... to C:/... so detect.ParseResource populates Root="C:"
	// identically to detect.Scope entries.
	if len(key) >= 10 && strings.HasPrefix(key, "file:///") && isLetter(key[8]) && key[9] == ':' {
		probe = key[8:]
	}
	r := detect.ParseResource(probe)
	return r.Scheme == "file" && r.Host == "" && sn.localScope.Contains(r)
}

// StoreOptions configures a cross-process provenance Store.
type StoreOptions struct {
	// Workspace lists declared workspace directories and URI roots. Local
	// filesystem entries bootstrap their directory subtrees; network URIs
	// bootstrap only the exact declared URI so attacker-injected subpaths on
	// allowed domains still register as OriginUntrustedResult.
	Workspace []string
	// SessionID identifies the host agent session (e.g. Claude Code session_id).
	// Empty for anonymous MCP stdio proxy processes.
	SessionID string
	// Stream opens a private per-process append-only NDJSON file (used by
	// long-lived wrap processes). False writes atomic one-shot files with
	// lock-free compaction (used by short-lived hook invocations).
	Stream bool
	// TTL expires observations older than Now()-TTL. Defaults to DefaultTTL.
	TTL time.Duration
	// Now supplies the current clock; defaults to time.Now.
	Now func() time.Time
}

type epochRecord struct {
	SessionID       string `json:"session_id,omitempty"`
	EpochUnixNano   int64  `json:"epoch,omitempty"`
	ResetUnixNano   int64  `json:"reset,omitempty"`
	UpdatedUnixNano int64  `json:"updated,omitempty"`
}

type streamCache struct {
	offset int64
	obs    []Observation
}

// Store persists and merges response provenance across OS processes without
// advisory file locks.
type Store struct {
	dir            string
	opts           StoreOptions
	localScope     detect.Scope
	exactBootstrap map[string]struct{}

	mu         sync.Mutex
	streamFile *os.File
	streamName string

	fileCache map[string][]Observation
	pCache    map[string]*streamCache

	lastEpoch          epochRecord
	lastSnap           *Snapshot
	oldestRetainedNano int64
}

// NewStore opens or creates a lock-free provenance store in dir.
func NewStore(dir string, opts StoreOptions) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("provenance store directory is empty")
	}
	if opts.TTL <= 0 {
		opts.TTL = DefaultTTL
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	var localScope detect.Scope
	exact := make(map[string]struct{}, len(opts.Workspace))
	if len(opts.Workspace) > 0 {
		if _, err := detect.NewScope(opts.Workspace); err != nil {
			return nil, err
		}
		var localDecls []string
		for _, w := range opts.Workspace {
			if k := CanonicalKey(w); k != "" {
				exact[k] = struct{}{}
			}
			r := detect.ParseResource(w)
			if r.Scheme == "file" && r.Host == "" {
				localDecls = append(localDecls, w)
			}
		}
		if len(localDecls) > 0 {
			var err error
			localScope, err = detect.NewScope(localDecls)
			if err != nil {
				return nil, err
			}
		}
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create provenance dir: %w", err)
	}

	st := &Store{
		dir:            dir,
		opts:           opts,
		localScope:     localScope,
		exactBootstrap: exact,
		fileCache:      make(map[string][]Observation),
		pCache:         make(map[string]*streamCache),
	}
	if opts.SessionID != "" {
		if _, err := st.syncSessionLocked(opts.Now().UnixNano()); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// Close releases any open append stream held by a Stream-mode Store.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streamFile == nil {
		return nil
	}
	err := s.streamFile.Close()
	s.streamFile = nil
	return err
}

// ObserveResult extracts target keys and (for SourcePrivate) winnowed payload
// hashes synchronously from rawResult, retaining no slices of rawResult.
func (s *Store) ObserveResult(tool string, class SourceClass, rawResult []byte) error {
	if s == nil {
		return nil
	}
	obs := Observation{
		Tool:    tool,
		Class:   class,
		Targets: ExtractResultTargets(rawResult),
	}
	if class == SourcePrivate {
		obs.Hashes = ExtractPrivateHashes(rawResult)
	}
	return s.Observe(obs)
}

// Observe persists one provenance Observation.
func (s *Store) Observe(obs Observation) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.opts.Now().UnixNano()
	if _, err := s.syncSessionLocked(now); err != nil {
		return err
	}

	if obs.ID == "" {
		obs.ID = randHex(12)
	}
	if obs.AtUnixNano == 0 {
		obs.AtUnixNano = now
	}
	if obs.SessionID == "" {
		obs.SessionID = s.opts.SessionID
	}
	obs.Targets = canonicalizeTargets(obs.Targets)
	if len(obs.Hashes) > MaxHashesPerObs {
		obs.Hashes = append([]uint64(nil), obs.Hashes[:MaxHashesPerObs]...)
	}

	if s.opts.Stream {
		return s.appendStreamLocked(now, obs)
	}
	return s.writeOneShotLocked(now, obs)
}

func (s *Store) appendStreamLocked(now int64, obs Observation) error {
	if s.streamFile == nil {
		name := fmt.Sprintf("p-%020d-%d-%s.ndjson", now, os.Getpid(), randHex(6))
		f, err := os.OpenFile(filepath.Join(s.dir, name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("open provenance stream: %w", err)
		}
		s.streamFile = f
		s.streamName = name
	}

	line, err := json.Marshal(obs)
	if err != nil {
		return fmt.Errorf("marshal observation: %w", err)
	}
	line = append(line, '\n')
	if _, err := s.streamFile.Write(line); err != nil {
		return fmt.Errorf("append provenance stream: %w", err)
	}
	return nil
}

func (s *Store) writeOneShotLocked(now int64, obs Observation) error {
	data, err := json.Marshal(obs)
	if err != nil {
		return fmt.Errorf("marshal observation: %w", err)
	}
	name := fmt.Sprintf("h-%020d-%s.json", now, randHex(8))
	if err := writeAtomicFile(s.dir, name, data); err != nil {
		return err
	}

	// Best-effort compaction when one-shot files accumulate.
	_ = s.compactLocked(now)
	return nil
}

func isHookObsFile(name string) bool {
	return strings.HasPrefix(name, "h-") && strings.HasSuffix(name, ".json")
}

func isCompactObsFile(name string) bool {
	return strings.HasPrefix(name, "c-") && strings.HasSuffix(name, ".json")
}

func decodeObsJSON(name string, raw []byte) ([]Observation, bool) {
	if isHookObsFile(name) {
		var o Observation
		if json.Unmarshal(raw, &o) != nil {
			return nil, false
		}
		return []Observation{o}, true
	}
	var list []Observation
	if json.Unmarshal(raw, &list) != nil {
		return nil, false
	}
	return list, true
}

// compactLocked merges existing h-*.json and c-*.json files into one new
// c-*.json before unlinking the merged inputs. If any candidate disappears
// mid-read, another process already compacted it, so aborting is safe.
func (s *Store) compactLocked(now int64) error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}

	var inputs []string
	hCount := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if isHookObsFile(name) {
			hCount++
			inputs = append(inputs, name)
		} else if isCompactObsFile(name) {
			inputs = append(inputs, name)
		}
	}
	if hCount < compactThreshold {
		return nil
	}

	cutoff := now - int64(s.opts.TTL)
	byID := make(map[string]Observation, hCount*2)
	for _, name := range inputs {
		raw, err := os.ReadFile(filepath.Join(s.dir, name))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		list, ok := decodeObsJSON(name, raw)
		if !ok {
			continue
		}
		for _, o := range list {
			if o.ID != "" && o.AtUnixNano >= cutoff {
				byID[o.ID] = o
			}
		}
	}

	merged := make([]Observation, 0, len(byID))
	for _, o := range byID {
		merged = append(merged, o)
	}
	sortObservations(merged)

	payload, err := json.Marshal(merged)
	if err != nil {
		return err
	}
	outName := fmt.Sprintf("c-%020d-%s.json", now, randHex(8))
	if err := writeAtomicFile(s.dir, outName, payload); err != nil {
		return err
	}
	for _, name := range inputs {
		_ = os.Remove(filepath.Join(s.dir, name))
	}
	return nil
}

// Reset advances the store's reset epoch so all prior observations across both
// wrap and hook surfaces are ignored immediately.
func (s *Store) Reset() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.opts.Now().UnixNano()
	prev, _ := s.readEpochLocked()
	if prev.UpdatedUnixNano > now {
		now = prev.UpdatedUnixNano
	}
	ep := epochRecord{
		SessionID:       s.opts.SessionID,
		EpochUnixNano:   now,
		ResetUnixNano:   now,
		UpdatedUnixNano: now,
	}
	if err := s.writeEpochLocked(ep); err != nil {
		return err
	}
	s.lastEpoch = ep
	s.lastSnap = nil
	return nil
}

// EvaluateCall loads the latest provenance snapshot and evaluates one tool call.
func (s *Store) EvaluateCall(targets []string, args map[string]any) CallReport {
	if s == nil {
		return CallReport{}
	}
	sn, err := s.Snapshot()
	if err != nil || sn == nil {
		return CallReport{}
	}
	return sn.Evaluate(targets, args)
}

// Snapshot reads and merges all active provenance observations in dir.
func (s *Store) Snapshot() (*Snapshot, error) {
	if s == nil {
		return &Snapshot{}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.opts.Now().UnixNano()
	ep, err := s.syncSessionLocked(now)
	if err != nil {
		return nil, err
	}

	var dirty bool
	for attempt := 0; attempt < 4; attempt++ {
		entries, err := os.ReadDir(s.dir)
		if err != nil {
			return nil, fmt.Errorf("read provenance dir: %w", err)
		}

		raceRetry := false
		seenFiles := make(map[string]struct{})
		seenP := make(map[string]struct{})

		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if strings.HasSuffix(name, ".tmp") || name == epochFileName {
				continue
			}

			switch {
			case isHookObsFile(name) || isCompactObsFile(name):
				seenFiles[name] = struct{}{}
				if _, ok := s.fileCache[name]; !ok {
					raw, err := os.ReadFile(filepath.Join(s.dir, name))
					if err != nil {
						if errors.Is(err, os.ErrNotExist) {
							raceRetry = true
							break
						}
						return nil, err
					}
					if list, ok := decodeObsJSON(name, raw); ok {
						s.fileCache[name] = list
						dirty = true
					}
				}

			case strings.HasPrefix(name, "p-") && strings.HasSuffix(name, ".ndjson"):
				seenP[name] = struct{}{}
				info, err := e.Info()
				if err != nil {
					if errors.Is(err, os.ErrNotExist) {
						raceRetry = true
						break
					}
					return nil, err
				}
				changed, race, err := s.readStreamDeltaLocked(name, info.Size(), now-int64(s.opts.TTL))
				if race {
					raceRetry = true
					break
				}
				if err != nil {
					return nil, err
				}
				if changed {
					dirty = true
				}
			}
		}

		if raceRetry {
			continue
		}

		for k := range s.fileCache {
			if _, ok := seenFiles[k]; !ok {
				delete(s.fileCache, k)
				dirty = true
			}
		}
		for k := range s.pCache {
			if _, ok := seenP[k]; !ok {
				delete(s.pCache, k)
				dirty = true
			}
		}
		break
	}

	cutoff := now - int64(s.opts.TTL)
	if !dirty && s.lastSnap != nil && ep == s.lastEpoch && (s.oldestRetainedNano == 0 || s.oldestRetainedNano >= cutoff) {
		return s.lastSnap, nil
	}

	sn, oldest := s.buildSnapshotLocked(cutoff, ep)
	s.lastSnap = sn
	s.lastEpoch = ep
	s.oldestRetainedNano = oldest
	return sn, nil
}

func (s *Store) readStreamDeltaLocked(name string, size int64, cutoff int64) (changed bool, race bool, err error) {
	sc, ok := s.pCache[name]
	if !ok {
		sc = &streamCache{}
		s.pCache[name] = sc
	}
	if size < sc.offset {
		sc.offset = 0
		sc.obs = nil
		changed = true
	}
	if size == sc.offset {
		return changed, false, nil
	}

	f, err := os.Open(filepath.Join(s.dir, name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, true, nil
		}
		return false, false, err
	}
	defer f.Close()

	if sc.offset > 0 {
		if _, err := f.Seek(sc.offset, io.SeekStart); err != nil {
			return false, false, err
		}
	}
	buf, err := io.ReadAll(f)
	if err != nil {
		return false, false, err
	}

	// Only consume newline-terminated lines so a concurrent partial write is
	// never parsed early and is picked up intact once its '\n' lands.
	lastNL := bytes.LastIndexByte(buf, '\n')
	if lastNL < 0 {
		return changed, false, nil
	}
	complete := buf[:lastNL+1]
	sc.offset += int64(len(complete))

	for len(complete) > 0 {
		idx := bytes.IndexByte(complete, '\n')
		line := bytes.TrimSpace(complete[:idx])
		complete = complete[idx+1:]
		if len(line) == 0 {
			continue
		}
		var o Observation
		if json.Unmarshal(line, &o) == nil {
			sc.obs = append(sc.obs, o)
			changed = true
		}
	}
	if len(sc.obs) > MaxStreamObs {
		kept := sc.obs[:0]
		for _, o := range sc.obs {
			if o.AtUnixNano >= cutoff {
				kept = append(kept, o)
			}
		}
		if len(kept) > MaxStreamObs {
			kept = kept[len(kept)-MaxStreamObs:]
		}
		sc.obs = append([]Observation(nil), kept...)
	}
	return changed, false, nil
}

func (s *Store) buildSnapshotLocked(cutoff int64, ep epochRecord) (*Snapshot, int64) {
	byID := make(map[string]Observation)
	accept := func(o Observation) {
		if o.ID == "" || o.AtUnixNano < cutoff || o.AtUnixNano < ep.ResetUnixNano {
			return
		}
		if ep.SessionID != "" {
			if o.SessionID != "" {
				if o.SessionID != ep.SessionID {
					return
				}
			} else if o.AtUnixNano < ep.EpochUnixNano {
				return
			}
		}
		if _, dup := byID[o.ID]; !dup {
			byID[o.ID] = o
		}
	}

	for _, list := range s.fileCache {
		for _, o := range list {
			accept(o)
		}
	}
	for _, sc := range s.pCache {
		for _, o := range sc.obs {
			accept(o)
		}
	}

	valid := make([]Observation, 0, len(byID))
	for _, o := range byID {
		valid = append(valid, o)
	}
	sortObservations(valid)

	// If even the newest observation is older than cutoff, byID is already empty.
	var oldest int64
	if len(valid) > 0 {
		oldest = valid[0].AtUnixNano
	}

	sn := &Snapshot{
		targets:        make(map[string]TargetRecord),
		hashes:         make(map[uint64]struct{}),
		localScope:     s.localScope,
		exactBootstrap: s.exactBootstrap,
	}

	for _, o := range valid {
		switch o.Class {
		case SourceUntrusted:
			sn.SessionUntrustedReads++
		case SourcePrivate:
			sn.SessionPrivateReads++
		}

		candOrigin := OriginTrustedResult
		if o.Class == SourceUntrusted {
			candOrigin = OriginUntrustedResult
		}
		for _, rawKey := range o.Targets {
			key := CanonicalKey(rawKey)
			if key == "" || sn.isBootstrapKey(key) {
				continue
			}
			cand := TargetRecord{
				Origin:     candOrigin,
				AtUnixNano: o.AtUnixNano,
				ObsID:      o.ID,
				SourceTool: o.Tool,
			}
			if prev, exists := sn.targets[key]; !exists || recordBeats(cand, prev) {
				sn.targets[key] = cand
			}
		}
	}

	// Retain up to MaxSessionHashes newest hashes across SourcePrivate reads.
	for i := len(valid) - 1; i >= 0 && len(sn.hashes) < MaxSessionHashes; i-- {
		for _, h := range valid[i].Hashes {
			sn.hashes[h] = struct{}{}
			if len(sn.hashes) >= MaxSessionHashes {
				break
			}
		}
	}

	return sn, oldest
}

func recordBeats(cand, prev TargetRecord) bool {
	if cand.AtUnixNano != prev.AtUnixNano {
		return cand.AtUnixNano < prev.AtUnixNano
	}
	// OriginTrustedResult (2) beats OriginUntrustedResult (3) on exact timestamp ties.
	if cand.Origin != prev.Origin {
		return cand.Origin < prev.Origin
	}
	return cand.ObsID < prev.ObsID
}

func sortObservations(list []Observation) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].AtUnixNano != list[j].AtUnixNano {
			return list[i].AtUnixNano < list[j].AtUnixNano
		}
		return list[i].ID < list[j].ID
	})
}

func (s *Store) syncSessionLocked(now int64) (epochRecord, error) {
	ep, err := s.readEpochLocked()
	if err != nil {
		return epochRecord{}, err
	}
	if s.opts.SessionID == "" {
		return ep, nil
	}
	if ep.SessionID == "" {
		// Record the initial non-empty SessionID without advancing EpochUnixNano
		// so anonymous MCP wrap observations from earlier in the same session remain visible.
		ep.SessionID = s.opts.SessionID
		ep.UpdatedUnixNano = now
		if err := s.writeEpochLocked(ep); err != nil {
			return epochRecord{}, err
		}
		return ep, nil
	}
	if ep.SessionID != s.opts.SessionID && now >= ep.UpdatedUnixNano {
		ep = epochRecord{
			SessionID:       s.opts.SessionID,
			EpochUnixNano:   now,
			ResetUnixNano:   ep.ResetUnixNano,
			UpdatedUnixNano: now,
		}
		if err := s.writeEpochLocked(ep); err != nil {
			return epochRecord{}, err
		}
	}
	return ep, nil
}

func (s *Store) readEpochLocked() (epochRecord, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, epochFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return epochRecord{}, nil
		}
		return epochRecord{}, err
	}
	var ep epochRecord
	if err := json.Unmarshal(raw, &ep); err != nil {
		return epochRecord{}, nil
	}
	return ep, nil
}

func (s *Store) writeEpochLocked(ep epochRecord) error {
	data, err := json.Marshal(ep)
	if err != nil {
		return err
	}
	return writeAtomicFile(s.dir, epochFileName, data)
}

func writeAtomicFile(dir, finalName string, data []byte) error {
	tmpName := fmt.Sprintf(".%s.%s.tmp", finalName, randHex(8))
	tmpPath := filepath.Join(dir, tmpName)
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, filepath.Join(dir, finalName)); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename temp file: %w", err)
	}
	return nil
}

func canonicalizeTargets(targets []string) []string {
	if len(targets) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(targets))
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		k := CanonicalKey(t)
		if k == "" {
			continue
		}
		if _, dup := seen[k]; !dup {
			seen[k] = struct{}{}
			out = append(out, k)
		}
	}
	sort.Strings(out)
	if len(out) > MaxTargetsPerObs {
		out = out[:MaxTargetsPerObs]
	}
	return out
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
