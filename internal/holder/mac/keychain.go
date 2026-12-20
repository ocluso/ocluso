//go:build darwin && cgo

// Package mac is what the key holder needs from macOS's Security framework:
// a file keychain whose items the holder itself owns, and a check of the code
// signature of the program at the other end of a socket. Only the holder
// (cmd/ocluso-holder) links it; the CLI stays free of cgo.
//
// An item is owned by the program that created it through this package: its
// access list trusts that program alone. Another program running as the same
// user is refused the value (errSecAuthFailed with prompts off), or macOS asks
// the person, which is why the docs say never to allow an unknown program.
// Items are never created with /usr/bin/security, which would trust that tool,
// and through it everyone.
package mac

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <pwd.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static void noPrompts(void) { SecKeychainSetUserInteractionAllowed(false); }

static OSStatus kcCreate(const char* path, const void* pw, UInt32 pwlen, SecKeychainRef* out) {
	OSStatus st = SecKeychainCreate(path, pwlen, pw, false, NULL, out);
	if (st) return st;
	// It stays open while the person is logged in: the holder unlocks it once
	// and must not find it locked after sleep. Reading an item still needs
	// the item's own access list.
	SecKeychainSettings s = { SEC_KEYCHAIN_SETTINGS_VERS1, false, false, INT_MAX };
	return SecKeychainSetSettings(*out, &s);
}

static OSStatus kcOpen(const char* path, SecKeychainRef* out) { return SecKeychainOpen(path, out); }

static OSStatus kcUnlock(SecKeychainRef kc, const void* pw, UInt32 pwlen) {
	SecKeychainStatus s = 0;
	if (SecKeychainGetStatus(kc, &s) == errSecSuccess && (s & kSecUnlockStateStatus)) return errSecSuccess;
	return SecKeychainUnlock(kc, pwlen, pw, true);
}

static OSStatus kcFind(SecKeychainRef kc, const char* svc, const char* acct, SecKeychainItemRef* item, void** data, UInt32* len) {
	return SecKeychainFindGenericPassword(kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, len, data, item);
}

// kcAdd creates an item that trusts only the program running this code.
static OSStatus kcAdd(SecKeychainRef kc, const char* svc, const char* acct, const char* label, const void* v, UInt32 vlen) {
	SecTrustedApplicationRef me = NULL;
	OSStatus st = SecTrustedApplicationCreateFromPath(NULL, &me);
	if (st) return st;
	CFArrayRef list = CFArrayCreate(NULL, (const void**)&me, 1, &kCFTypeArrayCallBacks);
	SecAccessRef acc = NULL;
	CFStringRef desc = CFStringCreateWithCString(NULL, label, kCFStringEncodingUTF8);
	st = SecAccessCreate(desc, list, &acc);
	if (st == errSecSuccess) {
		SecKeychainAttribute attrs[] = {
			{ kSecServiceItemAttr, (UInt32)strlen(svc), (void*)svc },
			{ kSecAccountItemAttr, (UInt32)strlen(acct), (void*)acct },
			{ kSecLabelItemAttr, (UInt32)strlen(label), (void*)label },
		};
		SecKeychainAttributeList al = { 3, attrs };
		SecKeychainItemRef it = NULL;
		st = SecKeychainItemCreateFromContent(kSecGenericPasswordItemClass, &al, vlen, v, kc, acc, &it);
		if (it) CFRelease(it);
		CFRelease(acc);
	}
	CFRelease(desc);
	CFRelease(list);
	CFRelease(me);
	return st;
}

static OSStatus kcDelete(SecKeychainItemRef it) { return SecKeychainItemDelete(it); }

// kcUpdate replaces an item's value in place; its access list stays as it is.
static OSStatus kcUpdate(SecKeychainItemRef it, const void* v, UInt32 vlen) {
	return SecKeychainItemModifyAttributesAndData(it, NULL, vlen, v);
}

// kcAccounts lists the accounts of svc's items: attributes only, which needs
// no access to any value.
static OSStatus kcAccounts(SecKeychainRef kc, const char* svc, CFArrayRef* out) {
	CFStringRef s = CFStringCreateWithCString(NULL, svc, kCFStringEncodingUTF8);
	CFArrayRef search = CFArrayCreate(NULL, (const void**)&kc, 1, &kCFTypeArrayCallBacks);
	const void* keys[] = { kSecClass, kSecAttrService, kSecMatchSearchList, kSecReturnAttributes, kSecMatchLimit };
	const void* vals[] = { kSecClassGenericPassword, s, search, kCFBooleanTrue, kSecMatchLimitAll };
	CFDictionaryRef q = CFDictionaryCreate(NULL, keys, vals, 5, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFTypeRef res = NULL;
	OSStatus st = SecItemCopyMatching(q, &res);
	CFRelease(q); CFRelease(search); CFRelease(s);
	*out = (CFArrayRef)res;
	return st;
}

static int accountAt(CFArrayRef a, CFIndex i, char* buf, int n) {
	CFDictionaryRef d = (CFDictionaryRef)CFArrayGetValueAtIndex(a, i);
	CFStringRef s = CFDictionaryGetValue(d, kSecAttrAccount);
	if (!s || CFGetTypeID(s) != CFStringGetTypeID()) return 0;
	return CFStringGetCString(s, buf, n, kCFStringEncodingUTF8);
}

static OSStatus kcPath(SecKeychainRef kc, char* buf, UInt32 n) { return SecKeychainGetPath(kc, &n, buf); }

// homeDir is the home folder from the user database, not $HOME, which
// whoever started the holder chose.
static int homeDir(char* buf, int n) {
	struct passwd pw, *res = NULL;
	char tmp[4096];
	if (getpwuid_r(getuid(), &pw, tmp, sizeof tmp, &res) != 0 || !res || !res->pw_dir) return 0;
	strncpy(buf, res->pw_dir, n - 1);
	buf[n - 1] = 0;
	return 1;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"unsafe"
)

// Status codes this package tells apart.
const (
	errSecItemNotFound = -25300
	errSecDuplicate    = -25299
	errSecAuthFailed   = -25293
	errSecInteraction  = -25308
	errSecNoSuchKC     = -25294
)

// ErrNotFound: no item under that name.
var ErrNotFound = errors.New("not in the holder's keychain")

// ErrNotOurs: the item is there but this program may not read it. Either
// another program made it, or this program's signature is not the one the item
// trusts (an ad hoc build after a rebuild, say).
var ErrNotOurs = errors.New("the keychain item belongs to another program")

// Status is a Security framework result code.
type Status int32

func (s Status) Error() string {
	msg := C.SecCopyErrorMessageString(C.OSStatus(s), nil)
	if msg == 0 {
		return fmt.Sprintf("Security error %d", int32(s))
	}
	defer C.CFRelease(C.CFTypeRef(msg))
	buf := make([]byte, 512)
	if C.CFStringGetCString(msg, (*C.char)(unsafe.Pointer(&buf[0])), C.CFIndex(len(buf)), C.kCFStringEncodingUTF8) == 0 {
		return fmt.Sprintf("Security error %d", int32(s))
	}
	return fmt.Sprintf("%s (%d)", C.GoString((*C.char)(unsafe.Pointer(&buf[0]))), int32(s))
}

func status(st C.OSStatus) error {
	switch st {
	case 0:
		return nil
	case errSecItemNotFound:
		return ErrNotFound
	case errSecAuthFailed, errSecInteraction:
		return fmt.Errorf("%w: %v", ErrNotOurs, Status(st))
	}
	return Status(st)
}

// NoPrompts stops macOS from asking the person on this process's behalf. The
// holder runs in the background: an item it can't read is an error to report,
// not a dialog for someone to click through.
func NoPrompts() { C.noPrompts() }

// Home is the user's home folder from the user database.
func Home() (string, error) {
	buf := make([]byte, 1024)
	if C.homeDir((*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf))) == 0 {
		return "", errors.New("could not look up the home folder")
	}
	return C.GoString((*C.char)(unsafe.Pointer(&buf[0]))), nil
}

// Keychain is an open keychain file.
type Keychain struct {
	ref C.SecKeychainRef
	pw  []byte // to unlock it again; nil for one unlocked by the system (login)
}

func cbytes(b []byte) (unsafe.Pointer, C.UInt32) {
	if len(b) == 0 {
		return nil, 0
	}
	return C.CBytes(b), C.UInt32(len(b))
}

// Create makes a new keychain file at path, locked with pw. It is not added
// to the user's search list, so other programs don't come across it and
// Keychain Access doesn't show it.
//
// One exception, found the hard way: macOS adds a new keychain file named
// login.keychain-db (in any folder) to the search list. Create refuses such
// names.
func Create(path string, pw []byte) (*Keychain, error) {
	if strings.HasPrefix(strings.ToLower(filepath.Base(path)), "login.") {
		return nil, fmt.Errorf("not creating %s: macOS would add a keychain with that name to your search list", path)
	}
	cp := C.CString(path)
	defer C.free(unsafe.Pointer(cp))
	p, n := cbytes(pw)
	defer C.free(p)
	var ref C.SecKeychainRef
	if err := status(C.kcCreate(cp, p, n, &ref)); err != nil {
		if ref != 0 {
			C.CFRelease(C.CFTypeRef(ref))
		}
		return nil, fmt.Errorf("could not create keychain %s: %w", path, err)
	}
	return &Keychain{ref: ref, pw: append([]byte(nil), pw...)}, nil
}

// Open opens an existing keychain file and unlocks it with pw. With a nil pw
// it is used as the system has it: the login keychain is unlocked at login.
func Open(path string, pw []byte) (*Keychain, error) {
	cp := C.CString(path)
	defer C.free(unsafe.Pointer(cp))
	var ref C.SecKeychainRef
	if err := status(C.kcOpen(cp, &ref)); err != nil {
		return nil, fmt.Errorf("could not open keychain %s: %w", path, err)
	}
	k := &Keychain{ref: ref, pw: append([]byte(nil), pw...)}
	if pw == nil {
		k.pw = nil
	}
	if err := k.unlock(); err != nil {
		k.Close()
		return nil, err
	}
	return k, nil
}

// Close lets go of the keychain. It stays unlocked for the session.
func (k *Keychain) Close() {
	if k.ref != 0 {
		C.CFRelease(C.CFTypeRef(k.ref))
		k.ref = 0
	}
}

// Path is the keychain's file.
func (k *Keychain) Path() string {
	buf := make([]byte, 1024)
	if C.kcPath(k.ref, (*C.char)(unsafe.Pointer(&buf[0])), C.UInt32(len(buf))) != 0 {
		return ""
	}
	return C.GoString((*C.char)(unsafe.Pointer(&buf[0])))
}

func (k *Keychain) unlock() error {
	if k.pw == nil {
		return nil
	}
	p, n := cbytes(k.pw)
	defer C.free(p)
	if st := C.kcUnlock(k.ref, p, n); st != 0 {
		return fmt.Errorf("could not unlock the holder's keychain: %w", Status(st))
	}
	return nil
}

// Get returns the value of service/account. Only the program the item
// trusts gets it without a prompt; with NoPrompts others get ErrNotOurs.
func (k *Keychain) Get(service, account string) ([]byte, error) {
	if err := k.unlock(); err != nil {
		return nil, err
	}
	cs, ca := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	var data unsafe.Pointer
	var n C.UInt32
	if err := status(C.kcFind(k.ref, cs, ca, nil, &data, &n)); err != nil {
		return nil, err
	}
	defer C.SecKeychainItemFreeContent(nil, data)
	return C.GoBytes(data, C.int(n)), nil
}

// Add stores a new item owned by this program. An item already under that
// name is an error: replacing is Delete then Add, on purpose.
func (k *Keychain) Add(service, account, label string, value []byte) error {
	if err := k.unlock(); err != nil {
		return err
	}
	cs, ca, cl := C.CString(service), C.CString(account), C.CString(label)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	defer C.free(unsafe.Pointer(cl))
	p, n := cbytes(value)
	defer C.free(p)
	st := C.kcAdd(k.ref, cs, ca, cl, p, n)
	if st == errSecDuplicate {
		return fmt.Errorf("%s is already in the keychain", account)
	}
	return status(st)
}

// Update replaces the value of an item this program owns, keeping the item
// and its access list: a policy change never leaves a moment with no item.
func (k *Keychain) Update(service, account string, value []byte) error {
	if err := k.unlock(); err != nil {
		return err
	}
	cs, ca := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	var it C.SecKeychainItemRef
	if err := status(C.kcFind(k.ref, cs, ca, &it, nil, nil)); err != nil {
		return err
	}
	defer C.CFRelease(C.CFTypeRef(it))
	p, n := cbytes(value)
	defer C.free(p)
	return status(C.kcUpdate(it, p, n))
}

// Delete removes service/account. Note that the keychain does not stop
// another program of the same user from deleting an item while the keychain
// is unlocked (tried: it succeeds even with delete in the item's access list).
// Deleting loses a key; it never reveals one.
func (k *Keychain) Delete(service, account string) error {
	if err := k.unlock(); err != nil {
		return err
	}
	cs, ca := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	var it C.SecKeychainItemRef
	if err := status(C.kcFind(k.ref, cs, ca, &it, nil, nil)); err != nil {
		return err
	}
	defer C.CFRelease(C.CFTypeRef(it))
	return status(C.kcDelete(it))
}

// Accounts lists the account names of service's items, sorted. It reads
// attributes only.
func (k *Keychain) Accounts(service string) ([]string, error) {
	if err := k.unlock(); err != nil {
		return nil, err
	}
	cs := C.CString(service)
	defer C.free(unsafe.Pointer(cs))
	var arr C.CFArrayRef
	st := C.kcAccounts(k.ref, cs, &arr)
	if st == errSecItemNotFound {
		return nil, nil
	}
	if err := status(st); err != nil {
		return nil, err
	}
	defer C.CFRelease(C.CFTypeRef(arr))
	var out []string
	buf := make([]byte, 512)
	for i := C.CFIndex(0); i < C.CFArrayGetCount(arr); i++ {
		if C.accountAt(arr, i, (*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf))) != 0 {
			out = append(out, C.GoString((*C.char)(unsafe.Pointer(&buf[0]))))
		}
	}
	sort.Strings(out)
	return out, nil
}
