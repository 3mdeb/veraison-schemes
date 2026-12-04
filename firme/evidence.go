// SPDX-FileCopyrightText: 2026 3mdeb <contact@3mdeb.com>
//
// SPDX-License-Identifier: Apache-2.0

package firme

import (
	"errors"
	"fmt"

	"github.com/veraison/cmw"
)

// CollectionItem is a record a CMW collection of evidence holds: its label
// and its media type, and whether the collection may go without it.
type CollectionItem struct {
	Label     string
	MediaType string
	Optional  bool
}

// CollectionMediaType returns the evidence media type of a CBOR CMW
// collection (draft-ietf-rats-msg-wrap) of a collection type.
func CollectionMediaType(collectionType string) string {
	return `application/cmw+cbor; cmwc_t="` + collectionType + `"`
}

// UnpackCollection decodes a CBOR CMW collection of the collection type and
// returns the value of each item's record, by label. Every item but the
// optional ones has to be there, and every item there has to be a record of
// its media type; other records are ignored.
func UnpackCollection(data []byte, collectionType string, items []CollectionItem) (map[string][]byte, error) {
	var bundle cmw.CMW
	if err := bundle.UnmarshalCBOR(data); err != nil {
		return nil, fmt.Errorf("evidence is not a CBOR CMW collection: %w", err)
	}
	if bundle.GetKind() != cmw.KindCollection {
		return nil, errors.New("evidence is a CMW record, not a collection")
	}
	if ctype, _ := bundle.GetCollectionType(); ctype != collectionType {
		return nil, fmt.Errorf("evidence collection type is %q, expected %q", ctype, collectionType)
	}
	out := map[string][]byte{}
	for _, item := range items {
		node, err := bundle.GetCollectionItem(item.Label)
		if err != nil || node == nil {
			if item.Optional {
				continue
			}
			return nil, fmt.Errorf("evidence has no %s: %w", item.Label, err)
		}
		typ, err := node.GetMonadType()
		if err != nil {
			return nil, fmt.Errorf("evidence %s is not a CMW record: %w", item.Label, err)
		}
		if typ != item.MediaType {
			return nil, fmt.Errorf("evidence %s has type %q, expected %q", item.Label, typ, item.MediaType)
		}
		if out[item.Label], err = node.GetMonadValue(); err != nil {
			return nil, err
		}
	}
	return out, nil
}
