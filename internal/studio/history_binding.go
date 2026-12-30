package studio

import "github.com/sevenhi/daepulse/internal/quality"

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

// bindHistoryCert ties business history readiness to the process-local history
// binding and the in-memory certificate mode proof. Cert mode is never added to
// persisted score/window fields (NodeScore.CertMode remains json:"-").
func (s *Service) bindHistoryCert(scores []quality.NodeScore, certState trojanCertState) {
	if s.quality == nil {
		return
	}
	for i := range scores {
		n := &scores[i]
		if n.Binding == "" || n.HistoryBinding == "" {
			invalidateScoreEvidence(n, "业务历史内存绑定缺失或已失效，需重新采样")
			continue
		}
		mode := n.CertMode
		if m, ok := certState.certModeFor(n.Name, *n); ok {
			mode = m
		}
		key := n.Binding + "|" + n.HistoryBinding
		s.histCertMu.Lock()
		if s.histCert == nil {
			s.histCert = map[string]string{}
		}
		prev, ok := s.histCert[key]
		if !ok {
			s.histCert[key] = mode
			s.histCertMu.Unlock()
			continue
		}
		if prev != mode {
			s.histCert[key] = mode
			s.histCertMu.Unlock()
			n.Business = nil
			invalidateScoreEvidence(n, "证书模式已变化，历史业务窗口失效")
			s.quality.Store().InvalidateBusinessHistory(n.Binding)
			continue
		}
		s.histCertMu.Unlock()
	}
}
