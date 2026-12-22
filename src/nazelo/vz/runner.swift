// nazelo-vz-runner: one external job in a Linux guest under Virtualization.framework.
//
//   nazelo-vz-runner KERNEL INITRD DISK CPUS MEMORY_MIB DEADLINE_SECONDS
//
// stdin is the request tar, stdout the answer tar (nazelo.guest_protocol). The
// VM has one read-only disk (the guest image), the guest's console on this
// process's stderr, and one virtio-console port named "nazelo" that carries the
// request and the answer, each as an 8-byte big-endian length then the bytes,
// and then one byte from the host saying it has the whole answer.
// No network, no shared directory, no socket device, no clipboard, no host
// service: the port is the guest's only way out, and it carries one exchange.
//
// Built and ad-hoc signed with the com.apple.security.virtualization
// entitlement by `python -m nazelo.vz_guest build-runner`.
import Foundation
import Virtualization

func fail(_ code: Int32, _ message: String) -> Never {
    FileHandle.standardError.write("nazelo-vz-runner: \(message)\n".data(using: .utf8)!)
    exit(code)
}

func readExactly(_ handle: FileHandle, _ count: Int) -> Data? {
    var data = Data()
    while data.count < count {
        let chunk = handle.readData(ofLength: min(1 << 20, count - data.count))
        if chunk.isEmpty { return nil }
        data.append(chunk)
    }
    return data
}

func frameLength(_ value: Int) -> Data {
    var big = UInt64(value).bigEndian
    return Data(bytes: &big, count: 8)
}

final class Lifecycle: NSObject, VZVirtualMachineDelegate {
    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        // The guest powers off right after answering: what it wrote may still
        // be in the pipe. The reader exits 0 once it has it all.
        DispatchQueue.main.asyncAfter(deadline: .now() + 10) {
            fail(3, "the guest stopped without a complete answer")
        }
    }
    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        fail(1, "guest stopped with an error: \(error)")
    }
}

// --validate: build and validate the configuration from the image, start
// nothing (a host without nested virtualization can still check this much).
let validateOnly = CommandLine.arguments.dropFirst().first == "--validate"
let args = validateOnly
    ? [CommandLine.arguments[0]] + Array(CommandLine.arguments.dropFirst(2))
    : CommandLine.arguments
guard args.count == 7, let cpus = Int(args[4]), let memoryMiB = UInt64(args[5]),
      let deadline = Double(args[6]) else {
    fail(64, "usage: nazelo-vz-runner [--validate] KERNEL INITRD DISK CPUS MEMORY_MIB DEADLINE_SECONDS")
}
guard validateOnly || VZVirtualMachine.isSupported else {
    fail(78, "Virtualization.framework is not available on this host")
}

// The whole request first: the guest reads it from the port in one frame.
let request = validateOnly ? Data() : FileHandle.standardInput.readDataToEndOfFile()

let configuration = VZVirtualMachineConfiguration()
configuration.platform = VZGenericPlatformConfiguration()
configuration.cpuCount = max(VZVirtualMachineConfiguration.minimumAllowedCPUCount,
                             min(cpus, VZVirtualMachineConfiguration.maximumAllowedCPUCount))
configuration.memorySize = memoryMiB * 1024 * 1024
let boot = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: args[1]))
boot.initialRamdiskURL = URL(fileURLWithPath: args[2])
boot.commandLine = "console=hvc0 rdinit=/init panic=-1 quiet"
configuration.bootLoader = boot

do {
    let disk = try VZDiskImageStorageDeviceAttachment(url: URL(fileURLWithPath: args[3]),
                                                      readOnly: true)
    configuration.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: disk)]
} catch {
    fail(66, "cannot attach the guest image \(args[3]): \(error)")
}

// The guest's console, for diagnostics only.
let console = VZVirtioConsoleDeviceSerialPortConfiguration()
console.attachment = VZFileHandleSerialPortAttachment(
    fileHandleForReading: Pipe().fileHandleForReading,
    fileHandleForWriting: FileHandle.standardError)
configuration.serialPorts = [console]

// The exchange port.
let toGuest = Pipe()
let fromGuest = Pipe()
let port = VZVirtioConsolePortConfiguration()
port.name = "nazelo"
port.isConsole = false
port.attachment = VZFileHandleSerialPortAttachment(
    fileHandleForReading: toGuest.fileHandleForReading,
    fileHandleForWriting: fromGuest.fileHandleForWriting)
let exchange = VZVirtioConsoleDeviceConfiguration()
exchange.ports[0] = port
configuration.consoleDevices = [exchange]

configuration.networkDevices = []
configuration.directorySharingDevices = []
configuration.socketDevices = []

do {
    try configuration.validate()
} catch {
    // Without virtualization in the hardware (a VM without nested
    // virtualization, as hosted CI runners are), VZ refuses to validate any
    // configuration at all: that says nothing about this one.
    if !VZVirtualMachine.isSupported {
        fail(78, "cannot validate here: Virtualization is not available on this hardware")
    }
    fail(1, "invalid VM configuration: \(error)")
}
if validateOnly {
    print("configuration valid: cpus=\(configuration.cpuCount) memory_mib=\(memoryMiB) "
          + "isSupported=\(VZVirtualMachine.isSupported)")
    exit(0)
}

let lifecycle = Lifecycle()
let machine = VZVirtualMachine(configuration: configuration)
machine.delegate = lifecycle

DispatchQueue.main.asyncAfter(deadline: .now() + deadline) {
    fail(124, "the guest did not answer within \(Int(deadline))s")
}

machine.start { result in
    if case .failure(let error) = result {
        fail(1, "the guest did not start: \(error)")
    }
    DispatchQueue.global().async {
        toGuest.fileHandleForWriting.write(frameLength(request.count) + request)
    }
    DispatchQueue.global().async {
        guard let header = readExactly(fromGuest.fileHandleForReading, 8) else {
            fail(2, "the guest closed the port without answering")
        }
        let size = header.withUnsafeBytes { Int(UInt64(bigEndian: $0.load(as: UInt64.self))) }
        guard let answer = readExactly(fromGuest.fileHandleForReading, size) else {
            fail(2, "the guest's answer was cut short")
        }
        FileHandle.standardOutput.write(answer)
        // The guest waits for this before it powers off: until then the end
        // of its answer may still be in its own queues.
        toGuest.fileHandleForWriting.write(Data([1]))
        // Done: the process's exit tears the VM down with it.
        exit(0)
    }
}

withExtendedLifetime((machine, lifecycle, toGuest, fromGuest)) {
    RunLoop.main.run()
}
