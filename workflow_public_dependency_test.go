package workflowpluginauth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublicWorkflowDependencyAccess(t *testing.T) {
	cases := []struct {
		file              string
		required          []string
		releaseTokenCount int
	}{
		{"ci.yml", []string{"go test -race -v ./...", "go vet ./...", "wfctl plugin validate --file plugin.json --strict-contracts", "image: postgres:17"}, 0},
		{"workflow-compat.yml", []string{"wfctl plugin validate --file plugin.json --strict-contracts", "go build -o bin/workflow-plugin-auth ./cmd/workflow-plugin-auth", ".github/fixtures/workflow-compat.yaml"}, 0},
		{"grpc-version-sync.yml", []string{"GH_TOKEN: ${{ secrets.RELEASES_TOKEN || secrets.GITHUB_TOKEN }}", "--pattern grpc-versions.txt", "PLUGIN_GRPC=$(go list -m -f '{{.Version}}' google.golang.org/grpc)", "if [ \"${PLUGIN_GRPC}\" != \"${WORKFLOW_GRPC}\" ]; then"}, 1},
		{"release.yml", []string{"GH_TOKEN: ${{ github.token }}", "GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}", "plugin validate-contract --for-publish", "plugin verify-capabilities --binary", "gh release edit", "token: ${{ secrets.repo_dispatch_token }}"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(".github", "workflows", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			source := string(raw)
			for _, forbidden := range []string{"GOPRIVATE:", "GONOSUMDB:", "GONOSUMCHECK:", "GOINSECURE:", "insteadOf"} {
				if strings.Contains(source, forbidden) {
					t.Errorf("public module workflow contains forbidden bypass %q", forbidden)
				}
			}
			if strings.Count(source, "RELEASES_TOKEN") != tc.releaseTokenCount {
				t.Error("unexpected release credential outside its scoped metadata operation")
			}
			for _, required := range tc.required {
				if !strings.Contains(source, required) {
					t.Errorf("existing workflow gate or scoped release authority missing: %q", required)
				}
			}
		})
	}
}
