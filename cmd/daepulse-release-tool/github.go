package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

const repo = "sevenhi/daepulse"
const api = "repos/" + repo

type assetInfo struct {
	ID                  int64
	Name, Digest, State string
	Size                int64
}
type release struct {
	ID     int64
	Draft  bool
	Tag    string `json:"tag_name"`
	Target string `json:"target_commitish"`
	Assets []assetInfo
}

var gh = runGH

func runGH(max int64, args ...string) []byte {
	c := exec.Command("gh", args...)
	r := must(c.StdoutPipe())
	done(c.Start())
	defer func() {
		if c.ProcessState == nil {
			c.Process.Kill()
			c.Wait()
		}
	}()
	b := read(r, max)
	done(c.Wait())
	return b
}
func get(path string, out any) { done(json.Unmarshal(gh(8<<20, "api", api+path), out)) }
func number(s string) int64 {
	n := must(strconv.ParseInt(s, 10, 64))
	check(n > 0 && fmt.Sprint(n) == s, "id")
	return n
}
func event(mode, event, ref, owner, tag, attempt string) {
	check(owner == repo && tagRE.MatchString(tag) && attempt == "1", "repository/tag/rerun")
	check(mode == "prepare" && event == "push" && ref == "refs/tags/"+tag || mode == "finalize" && event == "workflow_dispatch" && ref == "refs/heads/main", "event/ref")
}
func guard(tag, commit string) {
	check(shaRE.MatchString(commit) && tagRE.MatchString(tag), "invalid target")
	var ref struct {
		Ref    string
		Object struct{ SHA, Type string }
	}
	get("/git/ref/tags/"+tag, &ref)
	check(ref.Ref == "refs/tags/"+tag, "missing tag")
	obj := ref.Object
	for depth := 0; obj.Type == "tag"; depth++ {
		check(depth < 8 && shaRE.MatchString(obj.SHA), "tag depth")
		var annotated struct{ Object struct{ SHA, Type string } }
		get("/git/tags/"+obj.SHA, &annotated)
		obj = annotated.Object
	}
	check(obj.Type == "commit", "tag type")
	var cmp struct{ Status string }
	get("/compare/"+commit+"...main?per_page=1", &cmp)
	targetOK(commit, obj.SHA, cmp.Status)
	for _, p := range []string{".github/workflows/release.yml", "cmd/daepulse-release-tool", "internal/upgrade"} {
		reviewed(git("rev-parse", commit+":"+p), git("rev-parse", "HEAD:"+p))
	}
}
func unique(rs []release, tag, commit string, id int64) release {
	var found release
	for _, r := range rs {
		if r.Tag != tag {
			continue
		}
		check(id > 0 && r.ID == id && r.Draft && r.Target == commit && found.ID == 0, "release conflict")
		found = r
	}
	check(found.ID == id, "draft missing")
	return found
}
func snapshot(tag, commit string, id int64) release {
	var pages [][]release
	done(json.Unmarshal(gh(32<<20, "api", "--paginate", "--slurp", api+"/releases?per_page=100"), &pages))
	var all []release
	for _, p := range pages {
		all = append(all, p...)
	}
	r := unique(all, tag, commit, id)
	if id > 0 {
		var direct release
		get(fmt.Sprintf("/releases/%d", id), &direct)
		unique([]release{direct}, tag, commit, id)
		r = direct
	}
	return r
}
func inventory(r release, signed bool) map[string]assetInfo { return inventoryWith(r, allowed(signed)) }
func inventoryWith(r release, a map[string]int64) map[string]assetInfo {
	m := map[string]assetInfo{}
	ids := map[int64]bool{}
	for _, x := range r.Assets {
		check(x.ID > 0 && !ids[x.ID] && x.State == "uploaded" && x.Size > 0 && x.Size <= a[x.Name] && m[x.Name].ID == 0 && len(x.Digest) == 71, "asset metadata")
		ids[x.ID] = true
		m[x.Name] = x
	}
	check(len(m) == len(a), "asset count")
	return m
}
func artifactIdentity(run, attempt, id, digest string, actualID, actualRun int64, name, actualDigest string) {
	check(number(id) == actualID && number(run) == actualRun && name == "release-"+run+"-"+attempt && actualDigest == "sha256:"+digest && len(digest) == 64, "artifact identity")
}
func prepare(dir, tag, commit string) string {
	env := os.Getenv
	run, attempt, id, digest := env("GITHUB_RUN_ID"), env("GITHUB_RUN_ATTEMPT"), env("ARTIFACT_ID"), env("BUNDLE_SHA256")
	var a struct {
		ID           int64
		Name, Digest string
		Expired      bool
		Run          struct {
			ID   int64
			Head string `json:"head_sha"`
		} `json:"workflow_run"`
	}
	path := fmt.Sprintf("/actions/artifacts/%d", number(id))
	get(path, &a)
	artifactIdentity(run, attempt, id, digest, a.ID, a.Run.ID, a.Name, a.Digest)
	check(!a.Expired && a.Run.Head == commit, "artifact run")
	f := unpack(gh(140<<20, "api", api+path+"/zip"), digest)
	validate(f, tag, commit)
	done(os.Mkdir(dir, 0700))
	for k, b := range f {
		write(filepath.Join(dir, k), b)
	}
	snapshot(tag, commit, 0)
	guard(tag, commit)
	var r release
	done(json.Unmarshal(gh(1<<20, "api", api+"/releases", "-f", "tag_name="+tag, "-f", "target_commitish="+commit, "-F", "draft=true"), &r))
	check(r.ID > 0, "draft id")
	unique([]release{r}, tag, commit, r.ID)
	// Pin the POST responses before consulting the mutable draft.
	uploaded := r
	check(len(r.Assets) == 0, "nonempty draft")
	for _, k := range names {
		var x assetInfo
		done(json.Unmarshal(gh(1<<20, "api", fmt.Sprintf("https://uploads.github.com/repos/%s/releases/%d/assets?name=%s", repo, r.ID, k), "--input", filepath.Join(dir, k), "-H", "Content-Type: application/octet-stream", "-X", "POST"), &x))
		check(x.Name == k && x.Size == int64(len(f[k])) && x.Digest == "sha256:"+hash(f[k]), "upload receipt")
		uploaded.Assets = append(uploaded.Assets, x)
	}
	m := inventory(uploaded, false)
	check(maps.Equal(m, inventory(snapshot(tag, commit, r.ID), false)), "upload changed")
	token := prepareReceipt(tag, commit, r.ID, hash(f[manifest]), inventoryHash(m))
	fmt.Printf("prepare-v1 %s %s %d %s %s %s %s\n", tag, commit, r.ID, hash(f[manifest]), inventoryHash(m), token, must(json.Marshal(m)))
	return token
}
func inventoryHash(m map[string]assetInfo) string { return hash(must(json.Marshal(m))) }
func prepareReceipt(tag, commit string, id int64, manifestHash, inventory string) string {
	return hash([]byte(fmt.Sprintf("prepare-v1 %s %s %d %s %s", tag, commit, id, manifestHash, inventory)))
}
func signatureReceipt(id int64, x assetInfo) string {
	return fmt.Sprintf("%d:%d:%s", id, x.ID, x.Digest)
}
func finalize(tag, commit string, verifyAll func(files, string, string)) {
	id := number(os.Getenv("DRAFT_ID"))
	expected, original := os.Getenv("EXPECTED_MANIFEST"), os.Getenv("EXPECTED_INVENTORY")
	check(prepareReceipt(tag, commit, id, expected, original) == os.Getenv("PREPARE_RECEIPT"), "prepare receipt")
	current := func() map[string]assetInfo {
		guard(tag, commit)
		return inventory(snapshot(tag, commit, id), true)
	}
	before := current()
	unsigned := maps.Clone(before)
	delete(unsigned, signature)
	check(inventoryHash(unsigned) == original, "cold asset identity")
	check(signatureReceipt(id, before[signature]) == os.Getenv("SIGNATURE_RECEIPT"), "signature receipt")
	f := files{}
	for k, x := range before {
		f[k] = gh(x.Size, "api", fmt.Sprintf("%s/releases/assets/%d", api, x.ID), "-H", "Accept: application/octet-stream")
		check(x.Digest == "sha256:"+hash(f[k]) && x.Size == int64(len(f[k])), "download digest")
	}
	check(hash(f[manifest]) == expected, "cold manifest")
	verifyAll(f, tag, commit)
	check(maps.Equal(before, current()), "draft changed")
	gh(1<<20, "api", fmt.Sprintf("%s/releases/%d", api, id), "-X", "PATCH", "-F", "draft=false")
}
func targetOK(commit, actual, status string) {
	check(commit == actual && (status == "ahead" || status == "identical"), "tag drift or not main ancestor")
}
func reviewed(target, main string) { check(target == main, "unreviewed release code") }
