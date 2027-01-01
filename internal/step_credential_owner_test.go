package internal

import (
	"context"
	"strings"
	"testing"

	"github.com/GoCodeAlone/workflow-plugin-auth/internal/contracts"
	sdk "github.com/GoCodeAlone/workflow/plugin/external/sdk"
)

func TestCredentialRevoke_RequiresBothIdentityBindings(t *testing.T) {
	tests := []struct {
		name, credential, owner, requester string
		authorized                         bool
	}{
		{"matching", "credential-1", "owner-a", "owner-a", true},
		{"foreign", "credential-1", "owner-a", "requester-canary", false},
		{"missing-both", "credential-1", "", "", false},
		{"missing-owner", "credential-1", "", "owner-a", false},
		{"missing-requester", "credential-1", "owner-a", "", false},
		{"blank-both", "credential-1", " ", " ", false},
		{"no-credential", "", "owner-a", "owner-a", false},
		{"blank-credential", " ", "owner-a", "owner-a", false},
		{"not-exact-match", "credential-1", "owner-a ", "owner-a", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			step, err := (&authPlugin{}).CreateStep("step.auth_credential_revoke", "owner", nil)
			if err != nil {
				t.Fatal(err)
			}
			current := map[string]any{"credential_id": tt.credential, "owner_user_id": tt.owner, "user_id": tt.requester}
			result, err := step.Execute(context.Background(), nil, nil, current, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if result.Output["authorized"] != tt.authorized {
				t.Errorf("legacy authorized = %v, want %v", result.Output["authorized"], tt.authorized)
			}
			if tt.authorized {
				if result.Output["credential_id"] != tt.credential {
					t.Error("authorized receipt must retain exact credential ID")
				}
			} else {
				if _, present := result.Output["credential_id"]; present {
					t.Error("denial must not return an authorized credential ID")
				}
				diagnostic, _ := result.Output["error"].(string)
				if strings.Contains(diagnostic, "requester-canary") {
					t.Error("denial must not echo requester identity")
				}
			}

			handler := typedLegacyStep[*contracts.EmptyConfig, *contracts.CredentialRevokeInput, *contracts.CredentialRevokeOutput](func(name string, cfg map[string]any) sdk.StepInstance {
				return newCredentialRevokeStep(name, cfg)
			}, &contracts.CredentialRevokeOutput{})
			typed, err := handler(context.Background(), sdk.TypedStepRequest[*contracts.EmptyConfig, *contracts.CredentialRevokeInput]{
				Config: &contracts.EmptyConfig{},
				Input:  &contracts.CredentialRevokeInput{CredentialId: tt.credential, OwnerUserId: tt.owner, UserId: tt.requester},
			})
			if err != nil {
				t.Fatal(err)
			}
			if typed.Output.GetAuthorized() != tt.authorized {
				t.Errorf("typed authorized = %v, want %v", typed.Output.GetAuthorized(), tt.authorized)
			}
			if !tt.authorized && (typed.Output.GetCredentialId() != "" || strings.Contains(typed.Output.GetError(), "requester-canary")) {
				t.Error("typed denial leaked identity or an authorized credential ID")
			}
		})
	}
}
