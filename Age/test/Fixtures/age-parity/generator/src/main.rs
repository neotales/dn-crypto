use base64::{Engine, engine::general_purpose::STANDARD};
use neotales_age::{AgeFile,AgeIdentity,AgeRecipient};
use sha2::{Digest,Sha256,Sha512};
use ed25519_dalek::SigningKey;
use std::{error::Error, fs};
use serde_json::json;
const SIZES: [usize;6] = [0,1,65535,65536,65537,200000];
fn payload(n:usize)->Vec<u8>{(0..n).map(|i| ((i*37+11)%256) as u8).collect()}
fn identity(kind:&str)->Result<AgeIdentity,Box<dyn Error>> {
 Ok(match kind {
 "x25519"=>AgeIdentity::from_x25519_bytes([17;32]),
 "hybrid"=>AgeIdentity::from_hybrid_private_key_bytes([34;32])?,
 "scrypt"=>AgeIdentity::from_passphrase("synthetic-age-parity-passphrase")?,
 "ssh-ed25519"=>{
  let seed=[51;32]; let public=SigningKey::from_bytes(&seed).verifying_key().to_bytes();
  let mut wire=Vec::new(); wire.extend_from_slice(&11u32.to_be_bytes()); wire.extend_from_slice(b"ssh-ed25519"); wire.extend_from_slice(&32u32.to_be_bytes()); wire.extend_from_slice(&public);
  let hash=Sha512::digest(seed); let mut scalar=[0u8;32]; scalar.copy_from_slice(&hash[..32]); scalar[0]&=248; scalar[31]&=127; scalar[31]|=64;
  let curve=x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(scalar)).to_bytes();
  AgeIdentity::SshEd25519 { private_key:scalar, curve25519_public_key:curve, wire_key:wire }
 }, _=>unreachable!() })
}
fn main()->Result<(),Box<dyn Error>>{
 let verify=std::env::args().nth(1).as_deref()==Some("verify"); let mut entries=Vec::new();
 for kind in ["x25519","hybrid","scrypt","ssh-ed25519"] {
  let id=identity(kind)?; let recipient=if kind=="scrypt" {AgeRecipient::from_passphrase("synthetic-age-parity-passphrase", 10)?} else {id.recipient()?};
  let public=if kind=="scrypt" {String::new()} else if kind=="ssh-ed25519" { if let AgeIdentity::SshEd25519 {ref wire_key,..}=id {format!("ssh-ed25519 {}",STANDARD.encode(wire_key))} else {unreachable!()} } else {recipient.to_public_key()?};
  for n in SIZES { let plain=payload(n); let hash=Sha256::digest(&plain).iter().map(|b| format!("{b:02x}")).collect::<String>();
   for armored in [false,true] { if armored && (!(kind=="x25519"||kind=="hybrid") || n>1) {continue}
    let name=format!("{kind}-{n}.{}",if armored {"asc"} else {"age"});
    if verify { let input=fs::read(format!("reverse/{name}"))?; let result=AgeFile::decrypt(&input,&[id.clone()])?; assert_eq!(result,plain,"{name}"); println!("verified {name}"); }
    else {let out=if armored {AgeFile::encrypt_armored(&plain,&[recipient.clone()])?.into_bytes()} else {AgeFile::encrypt(&plain,&[recipient.clone()])?}; fs::write(format!("out/{name}"),out)?; entries.push(json!({"file":name,"stanza":kind,"size":n,"sha256":hash,"recipient":public,"seed":match kind {"x25519"=>"32 bytes of 0x11","hybrid"=>"32 bytes of 0x22","ssh-ed25519"=>"32 bytes of 0x33",_=>"synthetic passphrase"},"armor":armored})); }
   }
  }
 }
 if !verify {fs::write("out/manifest.json",serde_json::to_vec_pretty(&json!({"crate":"neotales-age 0.0.0-alpha.7","payload":"byte i = (37*i + 11) modulo 256","fixtures":entries}))?)?;}
 Ok(())
}
