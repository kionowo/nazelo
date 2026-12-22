import Foundation
import Virtualization

final class Lifecycle: NSObject, VZVirtualMachineDelegate {
    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        fputs("guest_stopped=1\n", stderr)
        exit(0)
    }
    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        fputs("guest_error=\(error)\n", stderr)
        exit(1)
    }
}

guard CommandLine.arguments.count == 3 else {
    fputs("usage: runner KERNEL INITRD\n", stderr)
    exit(64)
}
guard VZVirtualMachine.isSupported else {
    fputs("Virtualization.framework is unavailable on this host\n", stderr)
    exit(78)
}

do {
    let configuration = VZVirtualMachineConfiguration()
    configuration.platform = VZGenericPlatformConfiguration()
    configuration.cpuCount = 1
    configuration.memorySize = 256 * 1024 * 1024
    let boot = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: CommandLine.arguments[1]))
    boot.initialRamdiskURL = URL(fileURLWithPath: CommandLine.arguments[2])
    boot.commandLine = "console=hvc0 rdinit=/init panic=-1"
    configuration.bootLoader = boot
    let console = VZVirtioConsoleDeviceSerialPortConfiguration()
    // VZ rejects FileHandle.nullDevice as an input; a pipe whose write end is
    // released gives the guest console an immediate EOF and nothing else.
    console.attachment = VZFileHandleSerialPortAttachment(
        fileHandleForReading: Pipe().fileHandleForReading,
        fileHandleForWriting: FileHandle.standardOutput)
    configuration.serialPorts = [console]
    // No disk, network, directory sharing, sockets or host services.
    configuration.storageDevices = []
    configuration.networkDevices = []
    configuration.directorySharingDevices = []
    configuration.socketDevices = []
    try configuration.validate()
    let delegate = Lifecycle()
    let machine = VZVirtualMachine(configuration: configuration)
    machine.delegate = delegate
    DispatchQueue.main.asyncAfter(deadline: .now() + 60) {
        fputs("guest_deadline_exceeded=1\n", stderr)
        exit(124)
    }
    fputs("vm_memory_bytes=268435456 vcpu=1 disk_devices=0 network_devices=0\n", stderr)
    machine.start { result in
        if case .failure(let error) = result {
            fputs("guest_start_error=\(error)\n", stderr)
            exit(1)
        }
    }
    withExtendedLifetime((machine, delegate)) {
        RunLoop.main.run()
    }
} catch {
    fputs("vm_configuration_error=\(error)\n", stderr)
    exit(1)
}
