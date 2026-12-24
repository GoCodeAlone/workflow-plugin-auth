package workflowpluginauth

import (
	"testing"

	"github.com/GoCodeAlone/workflow/module"
	"github.com/GoCodeAlone/workflow/plugin/external/sdk"
	"github.com/GoCodeAlone/workflow/wftest"
	"golang.org/x/crypto/bcrypt"
)

// Exercise the same real registered auth step through the SDK map entrypoint,
// in-process Go bridge and parsed YAML engine. No recorder substitutes for
// authorization behavior. Keep these cases shared across entrypoints.
func TestPasswordVerificationEntrypointParity(t *testing.T) {
	const password = "synthetic-qualification-password"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	provider := NewAuthPlugin().(sdk.StepProvider)
	const stepType = "step.auth_password_verify"
	engine := NewAuthEnginePlugin()
	for _, tc := range []struct {
		name, password, hash string
		valid                bool
	}{
		{"match", password, string(hash), true},
		{"wrong-password", "different-synthetic-password", string(hash), false},
		{"malformed-hash", password, "not-a-bcrypt-hash", false},
		{"missing-password", "", string(hash), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := func() map[string]any { return map[string]any{"password": tc.password, "hash": tc.hash} }
			check := func(t *testing.T, out map[string]any) {
				t.Helper()
				if value, ok := out["valid"].(bool); !ok || value != tc.valid {
					t.Fatalf("unexpected verification decision, want valid=%v", tc.valid)
				}
			}
			t.Run("registered-sdk", func(t *testing.T) {
				step, err := provider.CreateStep(stepType, "verify", nil)
				if err != nil {
					t.Fatal(err)
				}
				result, err := step.Execute(t.Context(), nil, nil, input(), nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				check(t, result.Output)
			})
			t.Run("in-process-go", func(t *testing.T) {
				step, err := engine.StepFactories()[stepType]("verify", nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				pipelineStep := step.(module.PipelineStep)
				if pipelineStep.Name() != "verify" {
					t.Fatal("auth bridge lost configured step name")
				}
				result, err := pipelineStep.Execute(t.Context(), &module.PipelineContext{Current: input()})
				if err != nil {
					t.Fatal(err)
				}
				check(t, result.Output)
			})
			t.Run("parsed-yaml", func(t *testing.T) {
				h := wftest.New(t, wftest.WithPlugin(engine), wftest.WithYAML(`
pipelines:
  verify-password:
    steps:
      - name: verify
        type: step.auth_password_verify
      - name: verify-again
        type: step.auth_password_verify
`))
				result := h.ExecutePipeline("verify-password", input())
				if result.Error != nil {
					t.Fatal(result.Error)
				}
				check(t, result.StepResults["verify"])
				check(t, result.StepResults["verify-again"])
				if len(result.StepResults) != 2 {
					t.Fatal("distinct authored steps collided")
				}
				check(t, result.Output)
			})
		})
	}
}
