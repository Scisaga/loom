package control

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
)

func (runtime *Runtime) pushMaterialIDs(ctx context.Context, member Member, remote []FactFrontier, tables map[string]bool, ids []string) error {
	common := map[string]U64{}
	for _, local := range runtime.Authority.Frontier() {
		peer := frontierFor(remote, local.KeyID)
		if peer.Sequence > 0 {
			if id, err := runtime.Authority.materialAtSequence(peer.KeyID, peer.Sequence); err == nil && id == peer.TipMaterialID {
				common[local.KeyID] = min(local.Sequence, peer.Sequence)
			}
		}
	}
	sent, visiting := map[string]bool{}, map[string]bool{}
	var send func(string, bool) error
	send = func(id string, dependency bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if sent[id] {
			return nil
		}
		if visiting[id] {
			return errors.New("outgoing material dependency cycle")
		}
		body, err := runtime.Authority.Material(id)
		if err != nil {
			// A signed pending fact can still help a peer that already has its
			// dependency. It remains unprojected where that dependency is absent.
			if dependency && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		material, actual, err := EncodeMaterialFromBytes(body)
		if err != nil || actual != id {
			return errors.New("outgoing material differs from its original ID")
		}
		if material.Operation == "genesis" {
			if id != runtime.Config.GenesisID {
				return errors.New("outgoing material has another genesis")
			}
			return nil
		}
		if material.Sequence <= common[material.IssuerKeyID] {
			return nil
		}
		if tables != nil && !tables[material.ControlConfigID] {
			return errors.New("outgoing dependency requires an unknown peer member table")
		}
		visiting[id] = true
		if material.Sequence > 1 {
			if err := send(material.PreviousMaterialID, true); err != nil {
				return err
			}
		}
		for _, dependency := range material.Dependencies {
			if err := send(dependency, true); err != nil {
				return err
			}
		}
		var reply struct {
			MaterialID string `json:"material_id"`
			Status     string `json:"status"`
		}
		if err := runtime.peerJSON(ctx, member, http.MethodPut, "/internal/materials/"+strings.TrimPrefix(id, "sha256:"), body, &reply); err != nil {
			return err
		}
		if reply.MaterialID != id || reply.Status != "accepted" {
			return errors.New("peer did not accept the exact material original")
		}
		delete(visiting, id)
		sent[id] = true
		return nil
	}
	for _, id := range ids {
		if err := send(id, false); err != nil {
			return err
		}
	}
	return nil
}

func (runtime *Runtime) pushMaterialPrefixes(ctx context.Context, member Member, remote []FactFrontier, tables map[string]bool) error {
	ids := []string{}
	for _, local := range runtime.Authority.Frontier() {
		peer := frontierFor(remote, local.KeyID)
		if local.Sequence <= peer.Sequence {
			continue
		}
		bodies, err := runtime.Authority.MaterialsAfter(local.KeyID, peer.Sequence)
		if err != nil {
			return err
		}
		for _, body := range bodies {
			material, id, err := EncodeMaterialFromBytes(body)
			if err != nil {
				return err
			}
			if tables != nil && !tables[material.ControlConfigID] {
				break
			}
			ids = append(ids, id)
		}
	}
	return runtime.pushMaterialIDs(ctx, member, remote, tables, ids)
}
