// Command other plays "another program of the same user" in the holder's
// keychain tests: it tries to read or delete an item the test binary owns,
// with macOS's prompts turned off, and prints the Security result code.
package main

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <stdlib.h>
#include <string.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static int run(const char* path, const char* svc, const char* acct, int del) {
	SecKeychainSetUserInteractionAllowed(false);
	SecKeychainRef kc = NULL;
	OSStatus st = SecKeychainOpen(path, &kc);
	if (st) return st;
	SecKeychainItemRef it = NULL;
	UInt32 n = 0; void* data = NULL;
	st = SecKeychainFindGenericPassword(kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, del ? NULL : &n, del ? NULL : &data, &it);
	if (st == 0 && data) SecKeychainItemFreeContent(NULL, data);
	if (st == 0 && del) st = SecKeychainItemDelete(it);
	if (it) CFRelease(it);
	CFRelease(kc);
	return st;
}
*/
import "C"

import (
	"fmt"
	"os"
)

func main() {
	del := 0
	if len(os.Args) > 4 && os.Args[4] == "delete" {
		del = 1
	}
	fmt.Println(int(C.run(C.CString(os.Args[1]), C.CString(os.Args[2]), C.CString(os.Args[3]), C.int(del))))
}
