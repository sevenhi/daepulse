package studio

// Trojan certificate-mode constants used by non-sensitive reports.
const (
	TrojanCertModeStrict   = "strict"
	TrojanCertModePin      = "pin"
	TrojanCertModeInsecure = "insecure"
)

// TrojanCertModeReport is a non-sensitive per-node certificate-mode view.
// It deliberately contains no credential, endpoint, SNI, pin, or node name.
type TrojanCertModeReport struct {
	Ordinal     int    `json:"ordinal"`
	CertMode    string `json:"cert_mode"`
	InsecureTLS bool   `json:"insecure_tls"`
}

func makeTrojanCertModeReport(ordinal int, state trojanFrozenNode) TrojanCertModeReport {
	if !state.valid {
		return TrojanCertModeReport{Ordinal: ordinal}
	}
	mode := state.identity.certMode
	return TrojanCertModeReport{
		Ordinal:     ordinal,
		CertMode:    mode,
		InsecureTLS: mode == TrojanCertModeInsecure,
	}
}

// CertModeReportsA returns side A certificate modes in anonymous ordinal order.
func (s TrojanSnapshot) CertModeReportsA() []TrojanCertModeReport {
	out := make([]TrojanCertModeReport, len(s.stateA))
	for i, state := range s.stateA {
		ordinal := state.ordinal
		if ordinal == 0 {
			ordinal = i + 1
		}
		out[i] = makeTrojanCertModeReport(ordinal, state)
	}
	return out
}

// CertModeReportsB returns side B certificate modes in anonymous ordinal order.
func (s TrojanSnapshot) CertModeReportsB() []TrojanCertModeReport {
	out := make([]TrojanCertModeReport, len(s.stateB))
	for i, state := range s.stateB {
		ordinal := state.ordinal
		if ordinal == 0 {
			ordinal = i + 1
		}
		out[i] = makeTrojanCertModeReport(ordinal, state)
	}
	return out
}

// CertModeReport returns the non-sensitive certificate-mode view for one
// 1-based ordinal on side "A" or "B". It fails closed for invalid selectors.
func (s TrojanSnapshot) CertModeReport(side string, ordinal int) (TrojanCertModeReport, bool) {
	if ordinal < 1 {
		return TrojanCertModeReport{}, false
	}
	switch side {
	case "A":
		if ordinal > len(s.stateA) {
			return TrojanCertModeReport{}, false
		}
		state := s.stateA[ordinal-1]
		if state.ordinal == 0 {
			state.ordinal = ordinal
		}
		return makeTrojanCertModeReport(state.ordinal, state), true
	case "B":
		if ordinal > len(s.stateB) {
			return TrojanCertModeReport{}, false
		}
		state := s.stateB[ordinal-1]
		if state.ordinal == 0 {
			state.ordinal = ordinal
		}
		return makeTrojanCertModeReport(state.ordinal, state), true
	default:
		return TrojanCertModeReport{}, false
	}
}
