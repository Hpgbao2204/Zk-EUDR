package main
import "testing"
func TestClip(t *testing.T){
 sq:=[]pt{{0,0},{10,0},{10,10},{0,10}}
 if a:=clip(sq,5,5,15,15); a!=25 {t.Fatal(a)}
 tri:=[]pt{{0,0},{10,0},{0,10}}
 if a:=clip(tri,0,0,10,10); a!=50 {t.Fatal(a)}
 L:=[]pt{{0,0},{10,0},{10,2},{2,2},{2,10},{0,10}} // concave L, area 36
 if a:=clip(L,0,0,10,10); a!=36 {t.Fatal(a)}
 if a:=clip(L,1,1,3,3); a!=3 {t.Fatal(a)}
}
