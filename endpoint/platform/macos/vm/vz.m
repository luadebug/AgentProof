// agentproof-vz: boot one disposable Linux guest with Apple's Virtualization.framework.
//
// Usage: agentproof-vz --check KERNEL
//        agentproof-vz SPEC.json
//
// SPEC holds the kernel, initramfs, command line, processor count, memory size, the
// virtiofs shares and the inherited descriptors of the extra console ports. The machine
// has no network device. Its first console is this process's standard input and output;
// every further console port is one inherited socket, in SPEC order, so the guest sees
// them as /dev/hvc1, /dev/hvc2, ... The machine stops when it powers off, on SIGTERM,
// SIGINT or SIGHUP, and when the parent exits, so the guest never outlives its session.
//
// `--check` prints {"message", "fix"} as JSON and exits 125 when this Mac cannot run
// the guest; it exits 0 otherwise.
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <Virtualization/Virtualization.h>
#include <signal.h>
#include <stdio.h>
#include <sys/event.h>
#include <sys/sysctl.h>
#include <termios.h>
#include <unistd.h>

static const char* const entitlement = "com.apple.security.virtualization";
static struct termios saved;
static BOOL raw = NO;

static void restore(void) {
    if (raw) tcsetattr(STDIN_FILENO, TCSANOW, &saved);
}

static void finish(int code) {
    restore();
    fflush(stdout);
    _exit(code);
}

static void refuse(NSString* message, NSString* fix) {
    NSData* json = [NSJSONSerialization dataWithJSONObject:@{@"message": message, @"fix": fix} options:0 error:nil];
    fwrite(json.bytes, 1, json.length, stdout);
    fputc('\n', stdout);
    finish(125);
}

static void fail(NSString* what, NSError* error) {
    fprintf(stderr, "agentproof-vm: %s: %s\n", what.UTF8String,
            error ? error.localizedDescription.UTF8String : "failed");
    finish(125);
}

static BOOL entitled(void) {
    SecTaskRef task = SecTaskCreateFromSelf(kCFAllocatorDefault);
    if (!task) return NO;
    CFTypeRef value = SecTaskCopyValueForEntitlement(task, (__bridge CFStringRef)@(entitlement), NULL);
    CFRelease(task);
    BOOL granted = value && CFGetTypeID(value) == CFBooleanGetTypeID() && CFBooleanGetValue(value);
    if (value) CFRelease(value);
    return granted;
}

static void check(NSString* kernel) {
    int supported = 0;
    size_t size = sizeof supported;
    if (sysctlbyname("kern.hv_support", &supported, &size, NULL, 0) != 0 || !supported)
        refuse(@"this Mac has no hardware virtualization (kern.hv_support is 0)",
               @"Use a Mac with Intel VT-x and EPT, or expose VMX and EPT to this macOS virtual machine");
    if (!VZVirtualMachine.isSupported)
        refuse(@"Virtualization.framework does not support virtual machines on this Mac", @"");
    if (!entitled()) {
        NSString* helper = [NSString stringWithUTF8String:NSProcessInfo.processInfo.arguments[0].fileSystemRepresentation];
        refuse([NSString stringWithFormat:@"%@ lacks the %s entitlement", helper, entitlement],
               [NSString stringWithFormat:@"codesign --force --sign - --entitlements %@ %@",
                [[helper stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"vm/vz.entitlements"], helper]);
    }
    if (![NSFileManager.defaultManager isReadableFileAtPath:kernel])
        refuse([NSString stringWithFormat:@"the guest kernel %@ is missing", kernel],
               @"Rebuild AgentProof: xmake build agentproof-vm-image");
    finish(0);
}

static VZVirtualMachine* machine;

@interface Watcher : NSObject <VZVirtualMachineDelegate>
@end

@implementation Watcher
- (void)guestDidStopVirtualMachine:(VZVirtualMachine*)vm {
    finish(0);
}
- (void)virtualMachine:(VZVirtualMachine*)vm didStopWithError:(NSError*)error {
    fprintf(stderr, "agentproof-vm: the machine stopped: %s\n", error.localizedDescription.UTF8String);
    finish(1);
}
@end

static void stop(void) {
    if (machine.state == VZVirtualMachineStateRunning || machine.state == VZVirtualMachineStatePaused) {
        [machine stopWithCompletionHandler:^(NSError* error) { finish(error ? 1 : 0); }];
        return;
    }
    finish(1);
}

static VZVirtioConsoleDeviceSerialPortConfiguration* console(int in, int out) {
    VZVirtioConsoleDeviceSerialPortConfiguration* port =
        [[VZVirtioConsoleDeviceSerialPortConfiguration alloc] init];
    port.attachment = [[VZFileHandleSerialPortAttachment alloc]
        initWithFileHandleForReading:[[NSFileHandle alloc] initWithFileDescriptor:in closeOnDealloc:NO]
        fileHandleForWriting:[[NSFileHandle alloc] initWithFileDescriptor:out closeOnDealloc:NO]];
    return port;
}

int main(int argc, const char** argv) {
    @autoreleasepool {
        if (argc == 3 && strcmp(argv[1], "--check") == 0) check(@(argv[2]));
        if (argc != 2) {
            fprintf(stderr, "usage: agentproof-vz --check KERNEL | agentproof-vz SPEC.json\n");
            return 2;
        }
        NSError* error = nil;
        NSData* data = [NSData dataWithContentsOfFile:@(argv[1]) options:0 error:&error];
        if (!data) fail(@"spec", error);
        NSDictionary* spec = [NSJSONSerialization JSONObjectWithData:data options:0 error:&error];
        if (![spec isKindOfClass:NSDictionary.class]) fail(@"spec", error);

        VZLinuxBootLoader* loader = [[VZLinuxBootLoader alloc] initWithKernelURL:[NSURL fileURLWithPath:spec[@"kernel"]]];
        loader.initialRamdiskURL = [NSURL fileURLWithPath:spec[@"initrd"]];
        loader.commandLine = spec[@"cmdline"];

        VZVirtualMachineConfiguration* config = [VZVirtualMachineConfiguration new];
        // The Linux boot loader requires the generic platform configuration (macOS 12+).
        VZGenericPlatformConfiguration* platform = [[VZGenericPlatformConfiguration alloc] init];
        if (@available(macOS 13.0, *)) platform.machineIdentifier = [[VZGenericMachineIdentifier alloc] init];
        config.platform = platform;
        config.bootLoader = loader;
        config.CPUCount = MAX(VZVirtualMachineConfiguration.minimumAllowedCPUCount,
                              MIN([spec[@"cpus"] unsignedIntegerValue], VZVirtualMachineConfiguration.maximumAllowedCPUCount));
        const uint64_t memory = [spec[@"memory_mib"] unsignedLongLongValue] << 20;
        config.memorySize = MAX(VZVirtualMachineConfiguration.minimumAllowedMemorySize,
                                MIN(memory, VZVirtualMachineConfiguration.maximumAllowedMemorySize));
        // No network device: the guest has loopback only.
        config.networkDevices = @[];
        NSMutableArray* ports = [NSMutableArray arrayWithObject:console(STDIN_FILENO, STDOUT_FILENO)];
        for (NSNumber* fd in spec[@"ports"]) [ports addObject:console(fd.intValue, fd.intValue)];
        config.serialPorts = ports;
        NSMutableArray* shares = [NSMutableArray array];
        for (NSDictionary* share in spec[@"shares"]) {
            if (![VZVirtioFileSystemDeviceConfiguration validateTag:share[@"tag"] error:&error]) fail(@"share tag", error);
            VZVirtioFileSystemDeviceConfiguration* device =
                [[VZVirtioFileSystemDeviceConfiguration alloc] initWithTag:share[@"tag"]];
            device.share = [[VZSingleDirectoryShare alloc] initWithDirectory:
                [[VZSharedDirectory alloc] initWithURL:[NSURL fileURLWithPath:share[@"path"] isDirectory:YES]
                                              readOnly:[share[@"readonly"] boolValue]]];
            [shares addObject:device];
        }
        config.directorySharingDevices = shares;
        config.entropyDevices = @[[[VZVirtioEntropyDeviceConfiguration alloc] init]];
        if (![config validateWithError:&error]) fail(@"configuration", error);

        if (isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &saved) == 0) {
            // The guest's console owns line editing and signals; keystrokes pass through as typed.
            struct termios state = saved;
            cfmakeraw(&state);
            raw = tcsetattr(STDIN_FILENO, TCSANOW, &state) == 0;
        }
        machine = [[VZVirtualMachine alloc] initWithConfiguration:config queue:dispatch_get_main_queue()];
        Watcher* watcher = [Watcher new];
        machine.delegate = watcher;

        NSMutableArray* sources = [NSMutableArray array];
        const int numbers[] = {SIGTERM, SIGINT, SIGHUP};
        for (int index = 0; index < 3; ++index) {
            const int number = numbers[index];
            signal(number, SIG_IGN);
            dispatch_source_t source =
                dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, number, 0, dispatch_get_main_queue());
            dispatch_source_set_event_handler(source, ^{ stop(); });
            dispatch_resume(source);
            [sources addObject:source];
        }
        // The controller may be killed outright; the machine must not outlive it.
        const pid_t parent = getppid();
        dispatch_source_t orphan =
            dispatch_source_create(DISPATCH_SOURCE_TYPE_PROC, parent, DISPATCH_PROC_EXIT, dispatch_get_main_queue());
        dispatch_source_set_event_handler(orphan, ^{ stop(); });
        dispatch_resume(orphan);
        if (getppid() != parent || parent == 1) stop();

        [machine startWithCompletionHandler:^(NSError* error) {
            if (error) fail(@"start", error);
        }];
        dispatch_main();
    }
}
