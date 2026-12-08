package verifystapled

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha3"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcjson"
	"github.com/hlandau/xlog"

	"github.com/namecoin/ncbtcjson"
	"github.com/namecoin/ncrpcclient"
)

var log, logPublic = xlog.New("encaya.verifystapled")

var Log = logPublic

type StapledData struct {
	// To avoid cross-protocol attacks
	MessageHeader string
	PubType string

	// Domain name
	Domain string

	// Certified keys and certifying sigs (including Namecoin addresses/names)
	PubBase64 string
	SigsJSON string

	// Usage Constraints
	NotAfter string
}

type messageVerifier interface {
	address() string
	verifyMessage(message, sig string) bool
}

type namecoinVerifier struct {
	contextHeader   string
	namecoinAddress string
	namecoin        *ncrpcclient.Client
}

func newNamecoinVerifier(label, contextHeader string, namecoin *ncrpcclient.Client) (*namecoinVerifier, error) {
	// Prepend blockchain namespace
	blockchainName := "d/" + label

	// TODO: stream isolation
	nameData, err := namecoin.NameShow(blockchainName, &ncbtcjson.NameShowOptions{StreamID: ""})
	if err != nil {
		if jerr, ok := err.(*btcjson.RPCError); ok {
			if jerr.Code == btcjson.ErrRPCWallet {
				// ErrRPCWallet from name_show indicates that
				// the name does not exist.
				return nil, fmt.Errorf("name does not exist on blockchain: %s", blockchainName)
			}
		}

		// Some error besides NXDOMAIN happened; pass that error
		// through unaltered.
		return nil, err
	}

	nameAddress := nameData.Address

	return &namecoinVerifier{
		contextHeader: contextHeader,
		namecoinAddress: nameAddress,
		namecoin: namecoin,
	}, nil
}

func (v *namecoinVerifier) address() string {
	return v.namecoinAddress
}

func (v *namecoinVerifier) verifyMessage(message, sig string) bool {
	addressDecoded := AddressPassThrough(v.address())

	messageWithHeader := v.contextHeader + message

	verifyResult, err := v.namecoin.VerifyMessage(addressDecoded, sig, messageWithHeader)
	if err != nil {
		log.Debugf("blockchain message signature verification failed for %s: %s", v.address(), err)
		return false
	}
	if !verifyResult {
		log.Debugf("blockchain message signature verification returned false: %s", v.address())
		return false
	}

	return true
}

// onionVerifier uses Ed25519ctx. Nick Mathewson told me on IRC that this was
// likely to get standardized by Tor Project, but it isn't yet. Don't use this
// in production unless you're okay with a format rug pull.
type onionVerifier struct {
	contextHeader   string
	onionLabel      string
	onionPublicKey  ed25519.PublicKey
}

func getPublicKeyFromOnionLabel(onion2LDLabel string) (ed25519.PublicKey, error) {
	labelUpper := strings.ToUpper(onion2LDLabel)

	labelBytes, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(labelUpper)
	if err != nil {
		return nil, err
	}

	if len(labelBytes) != 32 + 2 + 1 {
		return nil, fmt.Errorf("Wrong label length")
	}

	version := labelBytes[32+2]
	if version != 3 {
		return nil, fmt.Errorf("Wrong version")
	}

	publicKeyBytes := labelBytes[:32]

	checksumPreimage := []byte(".onion checksum")
	checksumPreimage = append(checksumPreimage, publicKeyBytes...)
	checksumPreimage = append(checksumPreimage, version)

	checksum := sha3.Sum256(checksumPreimage)
	if !bytes.Equal(labelBytes[32:32+2], checksum[:2]) {
		return nil, fmt.Errorf("Wrong checksum")
	}

	return publicKeyBytes, nil
}

func newOnionVerifier(label, contextHeader string) (*onionVerifier, error) {
	publicKey, err := getPublicKeyFromOnionLabel(label)
	if err != nil {
		return nil, err
	}

	if !strings.HasSuffix(contextHeader, ": ") {
		return nil, fmt.Errorf("Invalid context header")
	}

	contextHeader = strings.TrimSuffix(contextHeader, ": ")

	return &onionVerifier{
		contextHeader: contextHeader,
		onionLabel: label,
		onionPublicKey: publicKey,
	}, nil
}

func (v *onionVerifier) address() string {
	return v.onionLabel
}

func (v *onionVerifier) verifyMessage(message, sig string) bool {
	opts := &ed25519.Options{
		Context: v.contextHeader,
	}

	err := ed25519.VerifyWithOptions(v.onionPublicKey, []byte(message), []byte(sig), opts)
	if err != nil {
		log.Debugf("onion message signature verification failed for %s: %s", v.address(), err)
		return false
	}

	return true
}

func (sd *StapledData) verifyAny(verifier messageVerifier) (ok bool, err error) {
	sigs := []map[string]string{}

	err = json.Unmarshal([]byte(sd.SigsJSON), &sigs)
	if err != nil {
		log.Debugf("failed to Unmarshal blockchain message sigs for %s: %s", sd.Domain, err)
		return false, nil
	}

	for _, sig := range sigs {
		sigAddress, ok := sig["blockchainaddress"]
		if !ok {
			log.Debugf("stapled signature does not contain address: %s", sd.Domain)
			continue
		}

		if sigAddress != verifier.address() {
			log.Debugf("stapled signature's address %s is not the current name owner %s: %s", sigAddress, verifier.address(), sd.Domain)
			continue
		}

		messageData := map[string]string{
			sd.PubType: sd.PubBase64,
			"domain": sd.Domain,
			"address": sigAddress,
		}

		if sd.NotAfter != "" {
			messageData["notafter"] = sd.NotAfter
		} else {
			log.Debugf("stapled notafter field missing: %s", sd.Domain)
		}

		messageDataBytes, err := json.Marshal(messageData)
		if err != nil {
			return false, fmt.Errorf("failed to Marshal blockchain message data: %w", err)
		}

		sigSig, ok := sig["blockchainsig"]
		if !ok {
			log.Debugf("stapled signature does not contain signature: %s", sd.Domain)
			continue
		}

		verifyResult := verifier.verifyMessage(string(messageDataBytes), sigSig)

		if !verifyResult {
			log.Debugf("blockchain message signature verification returned false: %s", sd.Domain)
			continue
		}

		// Signature check passed.
		return true, nil
	}

	// No sigs matched. Return no cert.
	log.Debugf("off-chain message list exhausted: %s", sd.Domain)
	return false, nil
}

func (sd *StapledData) Verify(namecoin *ncrpcclient.Client) (ok bool, err error) {
	if sd.MessageHeader == "" {
		// This is a software bug.
		return false, fmt.Errorf("empty message header")
	}

	if sd.PubType == "" {
		// This is a software bug.
		return false, fmt.Errorf("empty pubtype")
	}

	if sd.PubBase64 == "" {
		log.Debugf("empty stapled public key: %s", sd.Domain)
		return false, nil
	}

	if sd.SigsJSON == "" {
		log.Debugf("empty stapled signature list: %s", sd.Domain)
		return false, nil
	}

	var domainWithoutETLD string

	// Remove eTLD suffix
	if strings.HasSuffix(sd.Domain, ".bit") {
		domainWithoutETLD = strings.TrimSuffix(sd.Domain, ".bit")

		// Remove subdomain labels
		labels := strings.Split(domainWithoutETLD, ".")
		label := labels[len(labels)-1]

		verifier, err := newNamecoinVerifier(label, sd.MessageHeader, namecoin)
		if err != nil {
			log.Debugf("failed to create Namecoin verifier for %s: %s", sd.Domain, err)
			return false, nil
		}

		return sd.verifyAny(verifier)
	}

	if strings.HasSuffix(sd.Domain, ".bit.onion") {
		domainWithoutETLD = strings.TrimSuffix(sd.Domain, ".bit.onion")

		// Remove subdomain labels
		labels := strings.Split(domainWithoutETLD, ".")
		label := labels[len(labels)-1]

		verifier, err := newNamecoinVerifier(label, sd.MessageHeader, namecoin)
		if err != nil {
			log.Debugf("failed to create Namecoin verifier for %s: %s", sd.Domain, err)
			return false, nil
		}

		return sd.verifyAny(verifier)
	}

	if strings.HasSuffix(sd.Domain, ".bit.i2p") {
		domainWithoutETLD = strings.TrimSuffix(sd.Domain, ".bit.i2p")

		// Remove subdomain labels
		labels := strings.Split(domainWithoutETLD, ".")
		label := labels[len(labels)-1]

		verifier, err := newNamecoinVerifier(label, sd.MessageHeader, namecoin)
		if err != nil {
			log.Debugf("failed to create Namecoin verifier for %s: %s", sd.Domain, err)
			return false, nil
		}

		return sd.verifyAny(verifier)
	}

	if strings.HasSuffix(sd.Domain, ".onion") {
		domainWithoutETLD = strings.TrimSuffix(sd.Domain, ".onion")

		// Remove subdomain labels
		labels := strings.Split(domainWithoutETLD, ".")
		label := labels[len(labels)-1]

		verifier, err := newOnionVerifier(label, sd.MessageHeader)
		if err != nil {
			log.Debugf("failed to create Onion verifier for %s: %s", sd.Domain, err)
			return false, nil
		}

		return sd.verifyAny(verifier)
	}

	log.Debugf("eTLD doesn't support certification messages: %s", sd.Domain)
	return false, nil
}
