; ModuleID = '/home/meganerd/Documents/github/SOFTSPACE-WORKING-BACKUP/libdense/softtriad/campaigns/softforge-opt-v3-philosophers-stone/bin/repro_06_ct_select_mask.pre.bc'
source_filename = "/home/meganerd/Documents/github/SOFTSPACE-WORKING-BACKUP/libdense/softtriad/campaigns/softforge-opt-v3-philosophers-stone/reproducers/llvm19_gcc12_missed_opts/repro_06_ct_select_mask.c"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

; Function Attrs: noinline nounwind uwtable
define dso_local i32 @kernel_fn(i32 noundef %0, i32 noundef %1, i32 noundef %2) #0 {
  %4 = icmp eq i32 %0, 0
  %. = select i1 %4, i32 %1, i32 %2
  ret i32 %.
}

attributes #0 = { noinline nounwind uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }

!llvm.module.flags = !{!0, !1, !2, !3}
!llvm.ident = !{!4}

!0 = !{i32 1, !"wchar_size", i32 4}
!1 = !{i32 8, !"PIC Level", i32 2}
!2 = !{i32 7, !"PIE Level", i32 2}
!3 = !{i32 7, !"uwtable", i32 2}
!4 = !{!"Debian clang version 19.1.7 (3~deb12u1)"}
