; ModuleID = '/home/meganerd/Documents/github/SOFTSPACE-WORKING-BACKUP/libdense/softtriad/campaigns/softforge-opt-v3-philosophers-stone/bin/repro_05_kyber_div3329_barrett.out.bc'
source_filename = "/home/meganerd/Documents/github/SOFTSPACE-WORKING-BACKUP/libdense/softtriad/campaigns/softforge-opt-v3-philosophers-stone/reproducers/llvm19_gcc12_missed_opts/repro_05_kyber_div3329_barrett.c"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

; Function Attrs: noinline nounwind uwtable
define dso_local i32 @kernel_fn(i32 noundef %0, i32 noundef %1, i32 noundef %2) #0 {
  %4 = and i32 %0, 4095
  %5 = mul i32 %4, 16
  %6 = add i32 %5, 1665
  %sf3.x64 = zext i32 %6 to i64
  %sf3.bmul = mul i64 %sf3.x64, 1290167
  %7 = lshr i64 %sf3.bmul, 32
  %sf3.q0 = trunc i64 %7 to i32
  %8 = mul i32 %sf3.q0, 3329
  %sf3.rem = sub i32 %6, %8
  %sf3.rem_sub = sub i32 %sf3.rem, 3329
  %9 = xor i32 %sf3.rem_sub, -1
  %sf3.car = lshr i32 %9, 31
  %sf3.barrett_div3329 = add i32 %sf3.q0, %sf3.car
  %10 = and i32 %sf3.barrett_div3329, 15
  ret i32 %10
}

; Function Attrs: nocallback nofree nosync nounwind willreturn memory(argmem: readwrite)
declare void @llvm.lifetime.start.p0(i64 immarg, ptr nocapture) #1

; Function Attrs: nocallback nofree nosync nounwind willreturn memory(argmem: readwrite)
declare void @llvm.lifetime.end.p0(i64 immarg, ptr nocapture) #1

attributes #0 = { noinline nounwind uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { nocallback nofree nosync nounwind willreturn memory(argmem: readwrite) }

!llvm.module.flags = !{!0, !1, !2, !3}
!llvm.ident = !{!4}

!0 = !{i32 1, !"wchar_size", i32 4}
!1 = !{i32 8, !"PIC Level", i32 2}
!2 = !{i32 7, !"PIE Level", i32 2}
!3 = !{i32 7, !"uwtable", i32 2}
!4 = !{!"Debian clang version 19.1.7 (3~deb12u1)"}
