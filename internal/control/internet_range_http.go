package control

import (
	"encoding/json"
	"errors"
	"net/http"

	"loom/protocol"
)

type InternetRangeOperation struct {
	Schema    int                     `json:"schema"`
	Operation string                  `json:"operation"`
	Payload   InternetRangeSubmission `json:"payload"`
}

func (operation InternetRangeOperation) Validate() error {
	if operation.Schema != 3 || operation.Operation != "internet_range.put" {
		return errors.New("unknown Internet range operation")
	}
	return operation.Payload.Validate()
}

func (server *Server) handleRangeOperation(w http.ResponseWriter, r *http.Request, body []byte) bool {
	var header struct {
		Operation string `json:"operation"`
	}
	if json.Unmarshal(body, &header) != nil || header.Operation != "internet_range.put" {
		return false
	}
	var operation InternetRangeOperation
	if r.URL.RawQuery != "" || DecodeCanonical(body, &operation, ContractDecodeLimits{MaxBytes: controlHTTPBodyLimit, MaxDepth: 64, MaxItems: 1 << 20}) != nil {
		http.Error(w, "invalid canonical range operation", http.StatusBadRequest)
		return true
	}
	if len(operation.Payload.Value.Edits.Ownership) != 0 {
		http.Error(w, "scope ownership uses the authenticated node and service operations", http.StatusBadRequest)
		return true
	}
	certificate, err := server.Runtime.ChangeInternetRange(r.Context(), operation.Payload, server.now())
	if err != nil {
		writeRangeError(w, err)
		return true
	}
	writeCanonical(w, http.StatusOK, certificate)
	return true
}

func writeRangeError(w http.ResponseWriter, err error) {
	var conflict *protocol.InternetRangeConflict
	if errors.As(err, &conflict) {
		writeCanonical(w, http.StatusConflict, map[string]string{
			"owner_service_id": conflict.OwnerServiceID, "rule": string(conflict.Rule),
		})
		return
	}
	http.Error(w, err.Error(), http.StatusConflict)
}

func (server *Server) internalRangePrepare(w http.ResponseWriter, r *http.Request) {
	var request internetRangePrepare
	if !readDeviceJSON(w, r, &request) {
		return
	}
	if r.URL.RawQuery != "" || !server.memberProposer(r, request.Round.ProposerControlID) {
		http.Error(w, "member proposer authentication failed", http.StatusForbidden)
		return
	}
	promise, err := server.Runtime.Authority.rangePrepare(r.Context(), request, server.Config)
	if err != nil {
		writeRangeError(w, err)
		return
	}
	writeCanonical(w, http.StatusOK, promise)
}

func (server *Server) internalRangeAccept(w http.ResponseWriter, r *http.Request) {
	var request internetRangeAccept
	if !readDeviceJSON(w, r, &request) {
		return
	}
	if r.URL.RawQuery != "" || !server.memberProposer(r, request.Round.ProposerControlID) {
		http.Error(w, "member proposer authentication failed", http.StatusForbidden)
		return
	}
	vote, err := server.Runtime.Authority.rangeAccept(r.Context(), request, server.Config)
	if err != nil {
		writeRangeError(w, err)
		return
	}
	writeCanonical(w, http.StatusOK, vote)
}

func (server *Server) internalRangeConfirm(w http.ResponseWriter, r *http.Request) {
	var request InternetRangeCommitOriginal
	if !readDeviceJSON(w, r, &request) {
		return
	}
	if r.URL.RawQuery != "" || !server.memberRequest(r) {
		http.Error(w, "member authentication failed", http.StatusForbidden)
		return
	}
	certificate, err := server.Runtime.Authority.confirmInternetRange(r.Context(), request)
	if err != nil {
		writeRangeError(w, err)
		return
	}
	writeCanonical(w, http.StatusOK, certificate)
}

func (server *Server) internalRangeValue(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || !server.memberRequest(r) {
		http.NotFound(w, r)
		return
	}
	value, err := server.Runtime.Authority.rangeOriginals(r.PathValue("digest"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	writeCanonical(w, http.StatusOK, value)
}

func (server *Server) internalRangeAt(w http.ResponseWriter, r *http.Request) {
	if !server.memberRequest(r) {
		http.NotFound(w, r)
		return
	}
	server.rangeAt(w, r)
}

func (server *Server) rangeAt(w http.ResponseWriter, r *http.Request) {
	sequence, err := ParseU64(r.PathValue("sequence"))
	if err != nil || sequence == 0 || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	confirmation, err := server.Runtime.Authority.rangeConfirmationAt(sequence)
	if err != nil {
		http.Error(w, "confirmed range original unavailable", http.StatusServiceUnavailable)
		return
	}
	writeCanonical(w, http.StatusOK, confirmation)
}
