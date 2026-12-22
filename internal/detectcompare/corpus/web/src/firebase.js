// Firebase web config. These values identify the project; they are in every
// copy of the site that a browser downloads.
import { initializeApp } from "firebase/app";

export const app = initializeApp({
  apiKey: "@@firebase-api-key@@",
  authDomain: "acme-shop-web.firebaseapp.com",
  projectId: "acme-shop-web",
  storageBucket: "acme-shop-web.appspot.com",
  messagingSenderId: "@@text:sender_id=Firebase sender ID|604938271506@@",
  appId: "1:604938271506:web:@@text:app_id=Firebase app ID|8f3c2a91d0b7e6f45a1c9e@@",
});
