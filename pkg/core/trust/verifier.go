// Copyright 2020 Anapaya Systems
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// Modified for CION from verifier.go in
// github.com/scionproto/scion@v0.15.1/private/trust.

package trust

import (
	"context"
	"crypto/x509"
	"fmt"
	"math/rand/v2"
	"net"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/signed"

	"github.com/fancl20/cion/pkg/libs/expiring"
	"github.com/fancl20/cion/pkg/modules/trustdb"
)

const defaultCacheExpiration = time.Minute

// Verifier is used to verify control plane messages using the AS cert
// stored in the database.
type Verifier struct {
	// BoundIA when non-zero makes sure that only a signature originated from that IA
	// can be valid.
	BoundIA addr.IA
	// BoundISD when non-zero makes sure that only a signature originated within
	// that ISD can be valid, refusing any other before its TRC is reported.
	BoundISD addr.ISD
	// BoundServer binds a remote server to ask for missing crypto material.
	BoundServer net.Addr
	// Engine provides verified certificate chains.
	Engine Provider

	// MaxCacheExpiration bounds how long fetched chains are cached; zero
	// means a minute, and a chain's own validity can shorten the window.
	MaxCacheExpiration time.Duration
	// At is the time the signer's chain must be valid at, anchored by the
	// TRCs active now; zero means now. A verification at a given time reads
	// the provider past the cache, whose chains are the ones valid when
	// they were read.
	At time.Time

	// chains and notifies hold the verifier's recently used certificate
	// chains and deduplicate its TRC reports for a minute; the engine sets
	// both, and a verifier built without them verifies uncached, every
	// read through the provider.
	chains   *expiring.Map[string, [][]*x509.Certificate]
	notifies *expiring.Map[string, struct{}]
}

// Verify verifies the signature of the msg with a chain of the signer valid
// now, or at At when it is set.
func (v Verifier) Verify(ctx context.Context, signedMsg *cryptopb.SignedMessage,
	associatedData ...[]byte) (*signed.Message, error) {

	hdr, err := signed.ExtractUnverifiedHeader(signedMsg)
	if err != nil {
		return nil, err
	}

	var keyID cppb.VerificationKeyID
	if err := proto.Unmarshal(hdr.VerificationKeyID, &keyID); err != nil {
		return nil, serrors.Wrap("parsing verification key ID", err)
	}
	if len(keyID.SubjectKeyId) == 0 {
		return nil, serrors.Wrap("subject key ID must be set", err)
	}
	ia := addr.IA(keyID.IsdAs)
	if !v.BoundIA.IsZero() && !v.BoundIA.Equal(ia) {
		return nil, serrors.New("does not match bound ISD-AS", "expected", v.BoundIA, "actual", ia)
	}
	if ia.IsWildcard() {
		return nil, serrors.New("ISD-AS must not contain wildcard", "isd_as", ia)
	}
	if v.BoundISD != 0 && ia.ISD() != v.BoundISD {
		return nil, serrors.New("signer outside the bound ISD", "expected", v.BoundISD, "actual", ia)
	}
	id := cppki.TRCID{ISD: ia.ISD(),
		Base:   scrypto.Version(keyID.TrcBase),   // nolint - name from published protobuf
		Serial: scrypto.Version(keyID.TrcSerial), // nolint - name from published protobuf
	}
	if err := v.notifyTRC(ctx, id); err != nil {
		return nil, serrors.Wrap("reporting TRC", err, "id", id)
	}
	// The store keeps expired chains until its sweep; the query bound to the
	// verification's time leaves them out.
	at := v.At
	if at.IsZero() {
		at = time.Now()
	}
	query := trustdb.ChainQuery{
		IA:           ia,
		SubjectKeyID: keyID.SubjectKeyId,
		Validity:     cppki.Validity{NotBefore: at, NotAfter: at},
	}
	chains, err := v.getChains(ctx, query)
	if err != nil {
		return nil, serrors.Wrap("getting chains", err,
			"query.isd_as", query.IA,
			"query.subject_key_id", fmt.Sprintf("%x", query.SubjectKeyID),
			"query.validity", query.Validity.String(),
		)
	}
	for _, c := range chains {
		signedMsg, err := signed.Verify(signedMsg, c[0].PublicKey, associatedData...)
		if err == nil {
			return signedMsg, nil
		}
	}
	return nil, serrors.New("no chain in database can verify signature",
		"query.isd_as", query.IA,
		"query.subject_key_id", fmt.Sprintf("%x", query.SubjectKeyID),
		"query.validity", query.Validity.String(),
	)
}

func (v *Verifier) notifyTRC(ctx context.Context, id cppki.TRCID) error {
	key := fmt.Sprintf("notify-%s", id)
	if _, ok := v.notifies.Get(key); ok {
		return nil
	}
	if err := v.Engine.NotifyTRC(ctx, id, Server(v.BoundServer)); err != nil {
		return err
	}
	v.notifies.SetIfAbsent(key, struct{}{}, time.Now().Add(time.Minute))
	return nil
}

func (v *Verifier) getChains(ctx context.Context, q trustdb.ChainQuery) ([][]*x509.Certificate, error) {
	if !v.At.IsZero() {
		return v.Engine.GetChains(ctx, q, Server(v.BoundServer), At(v.At))
	}
	key := fmt.Sprintf("chain-%s-%x", q.IA, q.SubjectKeyID)

	if chains, ok := v.chains.Get(key); ok {
		return chains, nil
	}

	chains, err := v.Engine.GetChains(ctx, q, Server(v.BoundServer))
	if err != nil {
		return nil, err
	}
	if len(chains) != 0 {
		v.chains.SetIfAbsent(key, chains, time.Now().Add(v.cacheExpiration(chains)))
	}
	return chains, nil
}

func (v *Verifier) cacheExpiration(chains [][]*x509.Certificate) time.Duration {
	dur := v.MaxCacheExpiration
	if dur == 0 {
		dur = defaultCacheExpiration
	}
	validity := time.Duration(rand.Int64N(int64(dur-(dur/2))) + int64(dur/2))
	expiration := time.Now().Add(validity)
	for _, chain := range chains {
		if notAfter := chain[0].NotAfter; notAfter.Before(expiration) {
			expiration = notAfter
		}
	}
	return time.Until(expiration)
}
