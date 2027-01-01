package main

import (
	"encoding/json"
	"fmt"
	"os/exec"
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
	check((mode == "prepare" || mode == "finalize") && event == "workflow_dispatch" && ref == "refs/heads/main", "event/ref")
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

// paginatedAssets fetches every page of a single release's assets list and
// rejects duplicate asset IDs/names and missing/short intermediate pages.
func paginatedAssets(id int64) []assetInfo {
	check(id > 0, "asset page")
	var pages [][]assetInfo
	done(json.Unmarshal(gh(32<<20, "api", "--paginate", "--slurp", fmt.Sprintf("%s/releases/%d/assets?per_page=100", api, id)), &pages))
	check(len(pages) > 0, "asset pages")
	if len(pages) == 1 && len(pages[0]) == 0 {
		return nil
	}
	var out []assetInfo
	ids := map[int64]bool{}
	names := map[string]bool{}
	for i, page := range pages {
		check(len(page) > 0 && len(page) <= 100, "asset pages")
		if i < len(pages)-1 {
			check(len(page) == 100, "asset pages")
		}
		for _, x := range page {
			check(x.ID > 0 && x.Name != "" && !ids[x.ID] && !names[x.Name], "asset pages duplicate")
			ids[x.ID] = true
			names[x.Name] = true
			out = append(out, x)
		}
	}
	return out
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
		direct.Assets = paginatedAssets(id)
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

// verifyBuildRun independently checks the source build workflow run record:
// exact workflow/repository identity, tag push event aligned to tag/commit,
// completed successfully on the first attempt.
func verifyBuildRun(runID int64, tag, commit string) {
	check(runID > 0, "build run identity")
	var r struct {
		ID         int64
		Name, Path string
		Event      string
		Status     string
		Conclusion string
		HeadBranch string `json:"head_branch"`
		HeadSHA    string `json:"head_sha"`
		RunAttempt int64  `json:"run_attempt"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
	}
	get(fmt.Sprintf("/actions/runs/%d", runID), &r)
	check(r.ID == runID && r.Repository.FullName == repo &&
		r.Name == "Offline release" && r.Path == ".github/workflows/release.yml", "build workflow identity")
	check(r.Event == "push" && r.HeadBranch == tag && r.HeadSHA == commit, "build run tag push")
	check(r.Status == "completed" && r.Conclusion == "success" && r.RunAttempt == 1, "build run completion/attempt")
}
func inventoryHash(m map[string]assetInfo) string { return hash(must(json.Marshal(m))) }
func prepareReceipt(tag, commit string, id int64, manifestHash, inventory string) string {
	return hash([]byte(fmt.Sprintf("prepare-v1 %s %s %d %s %s", tag, commit, id, manifestHash, inventory)))
}
func targetOK(commit, actual, status string) {
	check(commit == actual && (status == "ahead" || status == "identical"), "tag drift or not main ancestor")
}
func reviewed(target, main string) { check(target == main, "unreviewed release code") }
