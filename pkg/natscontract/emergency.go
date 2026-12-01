package natscontract

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

func EmergencySubject(region, edgeID string) (string, error) {
	if !validPart(region) || !validPart(edgeID) {
		return "", errors.New("invalid emergency audience")
	}
	return "edge.emergency." + region + "." + edgeID, nil
}

func EmergencyDurableName(region, edgeID string) (string, error) {
	if !validPart(region) || !validPart(edgeID) {
		return "", errors.New("invalid emergency audience")
	}
	digest := sha256.Sum256([]byte(region + ":" + edgeID))
	return "EDGE_EMERGENCY_" + strings.ToUpper(hex.EncodeToString(digest[:12])), nil
}

func validPart(value string) bool {
	return value != "" && len(value) <= 64 && !strings.ContainsAny(value, ".*>/\\\r\n ")
}
