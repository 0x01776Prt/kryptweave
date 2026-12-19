package main

import (
	kw "example.com/kryptweave"
	"fmt"
	"log"
)

func main() {
	key, err := kw.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	ctx := "demo/tenant=42/invoice=1001"
	envelope, err := kw.Seal(key.PublicKey(), []byte("demo invoice"), ctx)
	if err != nil {
		log.Fatal(err)
	}
	plaintext, err := kw.Open(key, envelope, ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Envelope format:", kw.Prefix)
	fmt.Println("Envelope size:", len(envelope))
	fmt.Println("Decrypted synthetic data:", string(plaintext))
	_, err = kw.Open(key, envelope, "demo/tenant=43/invoice=1001")
	fmt.Println("Wrong context rejected:", err != nil)
}
