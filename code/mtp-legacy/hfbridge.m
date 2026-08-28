/*
 * hfbridge — 让 Mac 以蓝牙免提设备（HFP Hands-Free unit）身份接管小米手机的通话音频。
 * 使用 Apple 官方 IOBluetooth 的 IOBluetoothHandsFreeDevice（macOS 10.7+，macOS 26 运行时仍在）。
 * 全无线：手机只做基带，Mac 用自身麦克风与扬声器收声出声（框架内部走 VPIO，自带回声消除）。
 *
 * 编译：
 *   clang -fobjc-arc -framework Foundation -framework IOBluetooth -o hfbridge hfbridge.m
 * 用法：
 *   ./hfbridge --list                 列出已配对设备及是否为 HFP 音频网关
 *   ./hfbridge --auto                 连接手机，来电自动接听并把音频拉到 Mac
 *   ./hfbridge --dial 10000           连接手机后拨号，音频拉到 Mac
 *   ./hfbridge --addr XX-XX-... --auto  指定设备地址
 */

#import <Foundation/Foundation.h>
#import <IOBluetooth/IOBluetooth.h>

static BOOL gAuto = NO;
static NSString *gDial = nil;

@interface HFBridge : NSObject <IOBluetoothHandsFreeDeviceDelegate>
@property (nonatomic, strong) IOBluetoothHandsFreeDevice *hf;
@property (nonatomic, strong) IOBluetoothDevice *dev;
@end

@implementation HFBridge

- (void)log:(NSString *)fmt, ... {
    va_list args;
    va_start(args, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    NSLog(@"[hfbridge] %@", msg);
}

- (BOOL)attachTo:(IOBluetoothDevice *)device {
    self.dev = device;
    self.hf = [[IOBluetoothHandsFreeDevice alloc] initWithDevice:device delegate:self];
    if (!self.hf) {
        [self log:@"initWithDevice 失败"];
        return NO;
    }
    [self log:@"已创建 HF 单元，目标=%@ (%@)，开始连接 SLC", device.name ?: @"?", device.addressString];
    [self.hf connect];
    return YES;
}

#pragma mark - IOBluetoothHandsFreeDelegate

- (void)handsFree:(IOBluetoothHandsFree *)device connected:(NSNumber *)status {
    [self log:@"SLC connected status=%@ isConnected=%d", status, [self.hf isConnected]];
    if (gDial.length > 0) {
        [self log:@"拨号 %@", gDial];
        [self.hf dialNumber:gDial];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            [self log:@"transferAudioToComputer"];
            [self.hf transferAudioToComputer];
        });
    }
}

- (void)handsFree:(IOBluetoothHandsFree *)device disconnected:(NSNumber *)status {
    [self log:@"SLC disconnected status=%@", status];
}

- (void)handsFree:(IOBluetoothHandsFree *)device scoConnectionOpened:(NSNumber *)status {
    [self log:@"SCO 音频通道已打开 status=%@ —— 通话音频现在在 Mac 上", status];
}

- (void)handsFree:(IOBluetoothHandsFree *)device scoConnectionClosed:(NSNumber *)status {
    [self log:@"SCO 音频通道已关闭 status=%@", status];
}

#pragma mark - IOBluetoothHandsFreeDeviceDelegate

- (void)handsFree:(IOBluetoothHandsFreeDevice *)device incomingCallFrom:(NSString *)number {
    [self log:@"来电：%@", number];
    if (gAuto) {
        [self log:@"自动接听"];
        [self.hf acceptCall];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            [self.hf transferAudioToComputer];
        });
    }
}

- (void)handsFree:(IOBluetoothHandsFreeDevice *)device ringAttempt:(NSNumber *)ringAttempt {
    [self log:@"响铃 #%@", ringAttempt];
}

- (void)handsFree:(IOBluetoothHandsFreeDevice *)device isCallActive:(NSNumber *)isCallActive {
    [self log:@"通话激活=%@", isCallActive];
    if ([isCallActive intValue] == 1) {
        [self.hf transferAudioToComputer];
    }
}

- (void)handsFree:(IOBluetoothHandsFreeDevice *)device callSetupMode:(NSNumber *)mode {
    [self log:@"呼叫建立状态=%@ (1=来电 2=呼出 3=对方振铃)", mode];
}

- (void)handsFree:(IOBluetoothHandsFreeDevice *)device isServiceAvailable:(NSNumber *)v {
    [self log:@"网络服务可用=%@", v];
}

- (void)handsFree:(IOBluetoothHandsFreeDevice *)device signalStrength:(NSNumber *)v {
    [self log:@"信号强度=%@/5", v];
}

- (void)handsFree:(IOBluetoothHandsFreeDevice *)device batteryCharge:(NSNumber *)v {
    [self log:@"手机电量档=%@/5", v];
}

- (void)handsFree:(IOBluetoothHandsFreeDevice *)device subscriberNumber:(NSString *)n {
    [self log:@"本机号码=%@", n];
}

- (void)handsFree:(IOBluetoothHandsFreeDevice *)device unhandledResultCode:(NSString *)code {
    [self log:@"未处理 AT 响应：%@", code];
}

@end

#pragma mark - 主动配对（Mac 发起，手机端确认）

@interface Pairer : NSObject <IOBluetoothDevicePairDelegate>
@property (nonatomic, strong) IOBluetoothDevicePair *pair;
@property (nonatomic, assign) BOOL finished;
@property (nonatomic, assign) IOReturn result;
@end

@implementation Pairer

- (BOOL)pairWith:(IOBluetoothDevice *)dev timeout:(NSTimeInterval)timeout {
    self.finished = NO;
    self.result = kIOReturnError;
    self.pair = [IOBluetoothDevicePair pairWithDevice:dev];
    if (!self.pair) { NSLog(@"[pair] pairWithDevice 返回 nil"); return NO; }
    [self.pair setDelegate:self];
    IOReturn r = [self.pair start];
    NSLog(@"[pair] start() = 0x%x", r);
    if (r != kIOReturnSuccess) return NO;

    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeout];
    while (!self.finished && [deadline timeIntervalSinceNow] > 0) {
        [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.2]];
    }
    if (!self.finished) { NSLog(@"[pair] 超时未完成"); [self.pair stop]; return NO; }
    return self.result == kIOReturnSuccess;
}

- (void)devicePairingStarted:(id)sender { NSLog(@"[pair] started"); }
- (void)devicePairingConnecting:(id)sender { NSLog(@"[pair] connecting"); }

- (void)devicePairingPINCodeRequest:(id)sender {
    NSLog(@"[pair] 对端请求 PIN，回复 0000");
    BluetoothPINCode pin;
    memset(&pin, 0, sizeof(pin));
    pin.data[0] = '0'; pin.data[1] = '0'; pin.data[2] = '0'; pin.data[3] = '0';
    [self.pair replyPINCode:4 PINCode:&pin];
}

- (void)devicePairingUserConfirmationRequest:(id)sender numericValue:(BluetoothNumericValue)numericValue {
    NSLog(@"[pair] 数字比对请求，数值 %u，自动确认", (unsigned)numericValue);
    [self.pair replyUserConfirmation:YES];
}

- (void)devicePairingFinished:(id)sender error:(IOReturn)error {
    NSLog(@"[pair] finished error=0x%x", error);
    self.result = error;
    self.finished = YES;
}

@end

static void dumpSDP(IOBluetoothDevice *dev) {
    NSLog(@"[sdp] 对 %@ 执行 SDP 查询", dev.addressString);
    [dev performSDPQuery:nil];
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:6.0];
    while ([deadline timeIntervalSinceNow] > 0) {
        [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.2]];
    }
    NSArray *svcs = [dev services];
    printf("services=%lu isHandsFreeAudioGateway=%d isHandsFreeDevice=%d\n",
           (unsigned long)svcs.count, [dev isHandsFreeAudioGateway], [dev isHandsFreeDevice]);
    for (IOBluetoothSDPServiceRecord *r in svcs) {
        printf("  service: %s\n", [([r getServiceName] ?: @"(no name)") UTF8String]);
    }
}

static void listPaired(void) {
    NSArray *paired = [IOBluetoothDevice pairedDevices];
    if (paired.count == 0) {
        printf("没有已配对的经典蓝牙设备。请先在 Mac 与手机之间完成蓝牙配对。\n");
        return;
    }
    printf("已配对设备：\n");
    for (IOBluetoothDevice *d in paired) {
        printf("  name=%-28s addr=%-20s connected=%d isAG=%d isHF=%d\n",
               [(d.name ?: @"?") UTF8String],
               [(d.addressString ?: @"?") UTF8String],
               [d isConnected],
               [d isHandsFreeAudioGateway],
               [d isHandsFreeDevice]);
    }
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSString *addr = nil;
        BOOL doList = NO;
        BOOL doPair = NO;
        BOOL doSDP = NO;
        for (int i = 1; i < argc; i++) {
            NSString *a = [NSString stringWithUTF8String:argv[i]];
            if ([a isEqualToString:@"--list"]) doList = YES;
            else if ([a isEqualToString:@"--auto"]) gAuto = YES;
            else if ([a isEqualToString:@"--dial"] && i + 1 < argc) gDial = [NSString stringWithUTF8String:argv[++i]];
            else if ([a isEqualToString:@"--addr"] && i + 1 < argc) addr = [NSString stringWithUTF8String:argv[++i]];
            else if ([a isEqualToString:@"--pair"]) doPair = YES;
            else if ([a isEqualToString:@"--sdp"]) doSDP = YES;
        }

        if (doList) { listPaired(); return 0; }

        IOBluetoothDevice *target = nil;
        if (addr) {
            target = [IOBluetoothDevice deviceWithAddressString:addr];
        } else {
            for (IOBluetoothDevice *d in [IOBluetoothDevice pairedDevices]) {
                if ([d isHandsFreeAudioGateway]) { target = d; break; }
            }
        }
        if (!target) {
            fprintf(stderr, "未找到目标设备。用 --addr 指定手机蓝牙地址，或先运行 --list。\n");
            return 2;
        }

        if (doPair) {
            NSLog(@"[hfbridge] 开始与 %@ 配对（手机上如弹出确认请点同意）", target.addressString);
            Pairer *p = [[Pairer alloc] init];
            BOOL ok = [p pairWith:target timeout:60.0];
            printf("pair_result=%s paired=%d\n", ok ? "OK" : "FAIL", [target isPaired]);
            if (!ok) return 4;
        }

        if (doSDP) { dumpSDP(target); }

        if ((doPair || doSDP) && !gAuto && gDial.length == 0) {
            printf("done (pair/sdp only)\n");
            return 0;
        }

        HFBridge *bridge = [[HFBridge alloc] init];
        if (![bridge attachTo:target]) return 3;

        NSLog(@"[hfbridge] 进入事件循环，Ctrl+C 退出");
        [[NSRunLoop currentRunLoop] run];
    }
    return 0;
}
