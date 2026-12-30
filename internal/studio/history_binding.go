package studio

import (
	"strings"

	"github.com/sevenhi/daepulse/internal/quality"
)

func invalidateScoreEvidence(n *quality.NodeScore, reason string) {
	n.BusinessReady = false
	if n.Evidence == nil {
		return
	}
	for group, a := range n.Evidence {
		a.Ready = false
		a.Reason = reason
		n.Evidence[group] = a
	}
}

func hasBusinessHistory(n *quality.NodeScore) bool {
	for _, windows := range n.Business {
		if len(windows) > 0 {
			return true
		}
	}
	return false
}

// provenCurrentCertMode returns the current cert mode only when it has a
// provable source: the in-process Trojan sidecar proof, or a known non-Trojan
// protocol where cert mode is not applicable. Trojan/unknown protocols without
// current proof fail closed as unprovable.
func provenCurrentCertMode(certState trojanCertState, n *quality.NodeScore) (string, bool) {
	if certState.ProofReady {
		if mode, ok := certState.Proof[n.Name]; ok && mode != "" {
			return mode, true
		}
	}
	proto := strings.ToLower(strings.TrimSpace(certState.protoFor(n.Name, *n)))
	if proto != "" && proto != "trojan" {
		return "", true
	}
	return "", false
}

func clearHistoryForCert(n *quality.NodeScore, binding, reason string, store *quality.Store) {
	n.Business = nil
	invalidateScoreEvidence(n, reason)
	if store != nil && binding != "" {
		store.InvalidateBusinessHistory(binding)
	}
}

// bindHistoryCert ties business history readiness to the process-local history
// binding and the in-memory certificate mode proof. Cert mode is never added to
// persisted score/window fields (NodeScore.CertMode remains json:"-").
//
// On first sight the prior mode carried by the score is verified against the
// current provable mode before prior windows are trusted. A missing/unprovable
// prior provenance or a cert mode change before the first build rejects the
// inherited history immediately; only a proven, consistent mode is recorded.
func (s *Service) bindHistoryCert(scores []quality.NodeScore, certState trojanCertState) {
	if s.quality == nil {
		return
	}
	store := s.quality.Store()
	for i := range scores {
		n := &scores[i]
		if n.Binding == "" || n.HistoryBinding == "" {
			invalidateScoreEvidence(n, "业务历史内存绑定缺失或已失效，需重新采样")
			continue
		}
		priorMode := strings.TrimSpace(n.CertMode)
		hasHistory := hasBusinessHistory(n)
		currentMode, proven := provenCurrentCertMode(certState, n)
		key := n.Binding + "|" + n.HistoryBinding

		s.histCertMu.Lock()
		if s.histCert == nil {
			s.histCert = map[string]string{}
		}
		prev, seen := s.histCert[key]
		reject := false
		reason := ""
		if !proven {
			if hasHistory || n.BusinessReady || seen {
				reject = true
				reason = "证书模式来源不可验证，历史业务窗口失效"
				delete(s.histCert, key)
			}
		} else {
			if seen && prev != currentMode {
				reject = true
				reason = "证书模式已变化，历史业务窗口失效"
			} else if priorMode != "" && priorMode != currentMode {
				reject = true
				reason = "证书模式已变化，历史业务窗口失效"
			} else if !seen && hasHistory && priorMode == "" && currentMode != "" {
				reject = true
				reason = "历史业务窗口证书模式来源不可验证，窗口失效"
			}
			if !reject || reason == "证书模式已变化，历史业务窗口失效" {
				s.histCert[key] = currentMode
			}
		}
		s.histCertMu.Unlock()

		if reject {
			clearHistoryForCert(n, n.Binding, reason, store)
		}
	}
}
