package observability

import (
	"context"
	"fmt"
	"testing"
)

func TestMemorySpanExporterBoundedRing(t *testing.T) {
	exporter := NewMemorySpanExporterWithCapacity(3)
	for i := 0; i < 7; i++ {
		if err := exporter.ExportSpans(context.Background(), []SpanData{{Name: fmt.Sprintf("span-%d", i)}}); err != nil {
			t.Fatalf("ExportSpans(%d): %v", i, err)
		}
	}
	spans := exporter.Spans()
	if len(spans) != 3 || exporter.Capacity() != 3 || exporter.DroppedSpans() != 4 {
		t.Fatalf("retained=%d capacity=%d dropped=%d, want 3/3/4", len(spans), exporter.Capacity(), exporter.DroppedSpans())
	}
	for i, want := range []string{"span-4", "span-5", "span-6"} {
		if spans[i].Name != want {
			t.Fatalf("span %d = %q, want %q (oldest spans must be evicted)", i, spans[i].Name, want)
		}
	}
}

func TestMemorySpanExporterDefaultIsBounded(t *testing.T) {
	exporter := NewMemorySpanExporter()
	if exporter.Capacity() != DefaultMemorySpanExporterCapacity {
		t.Fatalf("default capacity = %d, want %d", exporter.Capacity(), DefaultMemorySpanExporterCapacity)
	}
	batch := make([]SpanData, DefaultMemorySpanExporterCapacity+1)
	for i := range batch {
		batch[i].Name = fmt.Sprintf("span-%d", i)
	}
	if err := exporter.ExportSpans(context.Background(), batch); err != nil {
		t.Fatalf("ExportSpans: %v", err)
	}
	if exporter.Len() != DefaultMemorySpanExporterCapacity || exporter.DroppedSpans() != 1 {
		t.Fatalf("retained=%d dropped=%d, want %d/1", exporter.Len(), exporter.DroppedSpans(), DefaultMemorySpanExporterCapacity)
	}
}
