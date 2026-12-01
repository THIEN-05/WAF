package natscontract

import "testing"

func TestEmergencySubjectsAndDurablesAreEdgeScoped(t *testing.T) {
	subjectA, err := EmergencySubject("r1", "edge-a")
	if err != nil || subjectA != "edge.emergency.r1.edge-a" {
		t.Fatalf("subject=%q err=%v", subjectA, err)
	}
	durableA, err := EmergencyDurableName("r1", "edge-a")
	if err != nil {
		t.Fatal(err)
	}
	durableB, err := EmergencyDurableName("r1", "edge-b")
	if err != nil {
		t.Fatal(err)
	}
	if durableA == durableB {
		t.Fatalf("different edges share durable consumer %q", durableA)
	}
	for _, invalid := range []struct{ region, edge string }{{"r.1", "e"}, {"r", "e>"}, {"", "e"}, {"r", "e\\n"}} {
		if _, err = EmergencySubject(invalid.region, invalid.edge); err == nil {
			t.Errorf("accepted invalid subject parts: %#v", invalid)
		}
	}
}
