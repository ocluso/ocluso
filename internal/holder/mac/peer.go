//go:build darwin && cgo

package mac

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation -lbsm
#include <Security/Security.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <bsm/libbsm.h>
#include <string.h>
#include <stdlib.h>

// peerCheck checks the code signature of the process at the other end of the
// unix socket fd against req. It goes by the audit token the kernel recorded
// for the connection, not by a pid looked up later, so a process that exits
// and has its pid reused can't stand in for the one that connected.
static OSStatus peerCheck(int fd, const char* req, int* pid) {
	audit_token_t tok;
	socklen_t len = sizeof tok;
	if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &tok, &len) != 0) return errSecIO;
	*pid = audit_token_to_pid(tok);
	CFDataRef d = CFDataCreate(NULL, (const UInt8*)&tok, sizeof tok);
	const void* k[] = { kSecGuestAttributeAudit };
	const void* v[] = { d };
	CFDictionaryRef attrs = CFDictionaryCreate(NULL, k, v, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	SecCodeRef code = NULL;
	OSStatus st = SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code);
	CFRelease(attrs); CFRelease(d);
	if (st) return st;
	CFStringRef rs = CFStringCreateWithCString(NULL, req, kCFStringEncodingUTF8);
	SecRequirementRef r = NULL;
	st = SecRequirementCreateWithString(rs, kSecCSDefaultFlags, &r);
	CFRelease(rs);
	if (st == errSecSuccess) {
		st = SecCodeCheckValidity(code, kSecCSDefaultFlags, r);
		CFRelease(r);
	}
	CFRelease(code);
	return st;
}

// ownInfo writes this program's Team ID (empty when it has none) and its
// designated requirement.
static OSStatus ownInfo(char* team, int tn, char* dr, int dn) {
	SecCodeRef me = NULL;
	SecStaticCodeRef sc = NULL;
	CFDictionaryRef info = NULL;
	team[0] = 0; dr[0] = 0;
	OSStatus st = SecCodeCopySelf(kSecCSDefaultFlags, &me);
	if (st) return st;
	st = SecCodeCopyStaticCode(me, kSecCSDefaultFlags, &sc);
	if (st == errSecSuccess) st = SecCodeCopySigningInformation(sc, kSecCSSigningInformation, &info);
	if (st == errSecSuccess) {
		CFStringRef t = CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
		if (t && CFGetTypeID(t) == CFStringGetTypeID()) CFStringGetCString(t, team, tn, kCFStringEncodingUTF8);
		CFRelease(info);
		SecRequirementRef r = NULL;
		if (SecCodeCopyDesignatedRequirement(sc, kSecCSDefaultFlags, &r) == errSecSuccess) {
			CFStringRef s = NULL;
			if (SecRequirementCopyString(r, kSecCSDefaultFlags, &s) == errSecSuccess) {
				CFStringGetCString(s, dr, dn, kCFStringEncodingUTF8);
				CFRelease(s);
			}
			CFRelease(r);
		}
	}
	if (sc) CFRelease(sc);
	CFRelease(me);
	return st;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"unsafe"
)

// PeerSatisfies reports whether the program at the other end of c is signed
// so that it meets the code requirement req (Apple's requirement language).
// It returns the peer's pid as the kernel recorded it.
func PeerSatisfies(c *net.UnixConn, req string) (pid int, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	cr := C.CString(req)
	defer C.free(unsafe.Pointer(cr))
	var st C.OSStatus
	var cpid C.int
	if cerr := raw.Control(func(fd uintptr) { st = C.peerCheck(C.int(fd), cr, &cpid) }); cerr != nil {
		return 0, cerr
	}
	if st != 0 {
		return int(cpid), fmt.Errorf("the caller's signature doesn't match: %w", Status(st))
	}
	return int(cpid), nil
}

var teamRe = regexp.MustCompile(`^[A-Z0-9]{10}$`)

// Self returns this program's Team ID ("" when it is signed ad hoc or not at
// all) and its designated requirement.
func Self() (team, requirement string, err error) {
	tb, db := make([]byte, 64), make([]byte, 4096)
	st := C.ownInfo((*C.char)(unsafe.Pointer(&tb[0])), C.int(len(tb)), (*C.char)(unsafe.Pointer(&db[0])), C.int(len(db)))
	if st != 0 {
		return "", "", Status(st)
	}
	team = C.GoString((*C.char)(unsafe.Pointer(&tb[0])))
	requirement = C.GoString((*C.char)(unsafe.Pointer(&db[0])))
	if team != "" && !teamRe.MatchString(team) {
		return "", "", errors.New("this program's Team ID is not one Apple issues")
	}
	return team, requirement, nil
}

// Callers is the requirement a caller of the holder must meet when the
// holder is signed with team: ocluso's CLI or app, Developer ID signed by
// that same team. It is the Touch ID helper's rule (since #54), with the app.
func Callers(team string) string {
	return `anchor apple generic and certificate leaf[subject.OU] = "` + team +
		`" and (identifier "dev.ocluso.cli" or identifier "dev.ocluso.app")`
}
