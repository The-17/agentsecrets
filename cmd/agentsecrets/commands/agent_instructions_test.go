package commands

import (
	"strings"
	"testing"
)

func TestMergeInstructionBlockIsIdempotent(t *testing.T) {
	base := "# Repo rules\n\nAlways run tests.\n"
	once := mergeInstructionBlock(base, agentSecretsBlock)
	if !strings.Contains(once, "# Repo rules") || !strings.Contains(once, agentSecretsBegin) {
		t.Fatal("first merge lost content or pointer")
	}
	twice := mergeInstructionBlock(once, agentSecretsBlock)
	if strings.Count(twice, agentSecretsBegin) != 1 {
		t.Fatalf("pointer duplicated: %d blocks", strings.Count(twice, agentSecretsBegin))
	}
	if twice != once {
		t.Fatal("second merge changed the file")
	}
}

func TestMergeInstructionBlockReplacesExistingPointer(t *testing.T) {
	existing := "# Repo\n\n" + agentSecretsBegin + "\nold pointer\n" + agentSecretsEnd + "\n\nTail\n"
	out := mergeInstructionBlock(existing, agentSecretsBlock)
	if strings.Contains(out, "old pointer") {
		t.Fatal("stale pointer was kept")
	}
	if !strings.Contains(out, "Tail") || !strings.Contains(out, "follow that workflow") {
		t.Fatal("merge lost surrounding content or new pointer")
	}
}
