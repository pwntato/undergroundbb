package handlers

import (
	"strings"

	"github.com/pwntato/undergroundbb/internal/db"
	"github.com/pwntato/undergroundbb/internal/models"
)

// defaultPageBudget is the most JSON a list page may weigh: a thread page,
// comments and reactions together, or a page of posts. A Lambda's synchronous
// response is limited to 6 MB; this leaves room for encoding and for the
// estimate being rough.
const defaultPageBudget = 4 << 20

func (h *Handler) pageBudgetBytes() int {
	if h.pageBudget > 0 {
		return h.pageBudget
	}
	return defaultPageBudget
}

// The wire size of one entry is its fields' base64 lengths plus a constant for
// the keys, quotes and commas. The constants are generous, and a test checks
// each estimate against the real JSON, so the budget errs on the safe side.
const (
	commentEntryOverhead  = 160
	reactionEntryOverhead = 112
	postEntryOverhead     = 160
)

func base64Len(n int) int { return 4 * ((n + 2) / 3) }

func commentWireSize(c models.Comment) int {
	return commentEntryOverhead + len(c.SK) + len(c.AuthorUserID) + len(c.SignedDay) +
		base64Len(len(c.Nonce)) + base64Len(len(c.Ciphertext)) + base64Len(len(c.Signature))
}

func postWireSize(p models.Post) int {
	return postEntryOverhead + len(p.SK) + len(p.AuthorUserID) + len(p.SignedDay) +
		base64Len(len(p.Nonce)) + base64Len(len(p.Ciphertext)) + base64Len(len(p.Signature))
}

// fitPostPage returns how many of the posts fit the budget. At the default
// caps a full page of 50 is about 0.9 MB; at the ceilings (100,000-byte body,
// 2,000-byte title) it is about 7 MB, over a Lambda response, so the page is
// cut and the caller's cursor continues from the last post kept. The first post
// is always kept, so every page makes progress.
func fitPostPage(posts []models.Post, budget int) int {
	total := 0
	for i, p := range posts {
		cost := postWireSize(p)
		if i > 0 && total+cost > budget {
			return i
		}
		total += cost
	}
	return len(posts)
}

func reactionWireSize(x models.Reaction) int {
	return reactionEntryOverhead + len(x.SK) + base64Len(len(x.Nonce)) + base64Len(len(x.Ciphertext))
}

// fitThreadPage decides how much of a page goes out: it returns how many of the
// comments, and how many of the reactions, fit the budget. Reactions arrive in
// the thread's order (the reads' ranges guarantee it), so a prefix of the
// comments owns a prefix of the reactions: those whose sort key is at or before
// "RXN#<last kept path>$". The comments after the cut are not lost, because the
// caller's cursor continues from the last one kept, and neither are their
// reactions, which the next page reads along with them.
//
// The first comment is always kept, so every page makes progress, and so are
// the post's own reactions on the first page: nothing here can split what
// belongs to one target.
func fitThreadPage(comments []models.Comment, reactions []models.Reaction, budget int) (keepComments, keepReactions int) {
	if len(comments) == 0 {
		return 0, len(reactions)
	}
	total, j := 0, 0
	for i, c := range comments {
		upTo := db.ReactionSortKeyPrefix + strings.TrimPrefix(c.SK, db.CommentSortKeyPrefix) + "$"
		cost, k := commentWireSize(c), j
		for k < len(reactions) && reactions[k].SK <= upTo {
			cost += reactionWireSize(reactions[k])
			k++
		}
		if i > 0 && total+cost > budget {
			return i, j
		}
		total += cost
		j = k
	}
	return len(comments), len(reactions)
}
