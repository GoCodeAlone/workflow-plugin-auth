package internal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/GoCodeAlone/workflow-plugin-auth/internal/contracts"
	sdk "github.com/GoCodeAlone/workflow/plugin/external/sdk"
)

func TestMagicLinkVerify_PersistedExpiryRequired(t *testing.T) {
	token := "synthetic-magic-token"
	sum := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(sum[:])
	now := time.Now().UTC()
	tests := []struct {
		name, token, expiry string
		valid               bool
	}{
		{"active", token, now.Add(time.Hour).Format(time.RFC3339), true},
		{"wrong-token", "wrong", now.Add(time.Hour).Format(time.RFC3339), false},
		{"expired", token, now.Add(-time.Minute).Format(time.RFC3339), false},
		{"missing", token, "", false},
		{"malformed", token, "not-a-time", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			step, err := (&authPlugin{}).CreateStep("step.auth_magic_link_verify", "expiry", nil)
			if err != nil {
				t.Fatal(err)
			}
			data := map[string]any{"token": tt.token, "stored_hash": hash}
			if tt.expiry != "" {
				data["expires_at"] = tt.expiry
			}
			result, err := step.Execute(context.Background(), nil, nil, data, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if result.Output["valid"] != tt.valid {
				t.Errorf("registered legacy step valid = %v, want %v", result.Output["valid"], tt.valid)
			}

			handler := typedLegacyStep[*contracts.EmptyConfig, *contracts.MagicLinkVerifyInput, *contracts.MagicLinkVerifyOutput](func(name string, cfg map[string]any) sdk.StepInstance {
				return newMagicLinkVerifyStep(name, cfg)
			}, &contracts.MagicLinkVerifyOutput{})
			typed, err := handler(context.Background(), sdk.TypedStepRequest[*contracts.EmptyConfig, *contracts.MagicLinkVerifyInput]{
				Config: &contracts.EmptyConfig{},
				Input:  &contracts.MagicLinkVerifyInput{Token: tt.token, StoredHash: hash, ExpiresAt: tt.expiry},
			})
			if err != nil {
				t.Fatal(err)
			}
			if typed.Output.GetValid() != tt.valid {
				t.Errorf("typed handler valid = %v, want %v", typed.Output.GetValid(), tt.valid)
			}
		})
	}
}
